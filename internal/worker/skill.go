package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/alpha-omega-security/harness"
	"gorm.io/gorm"

	"scrutineer/internal/coverage"
	"scrutineer/internal/db"
	"scrutineer/internal/ossscanner"
	"scrutineer/internal/repoconfig"
	"scrutineer/internal/skills"
	"scrutineer/internal/verification"
)

const (
	filePerm                  = 0o644
	defaultSkillOutputFile    = "report.json"
	skillSchemaFile           = "schema.json"
	schemaRepairMaxTurns      = 4
	schemaRepairReportMaxSize = 4000
	deepDiveSkillName         = "security-deep-dive"
	embeddedNativeSkillName   = "embedded-native"
	refusalAuditSkillName     = deepDiveSkillName
	refusalAuditOutputFile    = "refusal_audit.json"
	refusalAuditMaxTurns      = 3
	threatModelSkillName      = "threat-model"
	reconSkillName            = "recon"
	historySkillName          = "history"
)

// skillContext is the JSON document scrutineer writes to ./context.json in
// every skill workspace before invoking claude. Skills that need to know who
// they are scanning (or need to call back into scrutineer) read this file.
type skillContext struct {
	Repository skillContextRepo  `json:"repository"`
	Commit     string            `json:"commit,omitempty"`
	Packages   []skillContextPkg `json:"packages,omitempty"`
	// Scrutineer lets a skill call back into the host app: list prior scans,
	// enqueue further skills, read reports. The schema is openapi.yaml at
	// the repo root.
	Scrutineer skillContextScrutineer `json:"scrutineer"`
}

// skillContextOSSScanner is the project's Anthropic OSS Scanner enrolment plus
// the workspace-relative paths of the maintainer files staged from it.
type skillContextOSSScanner struct {
	ossscanner.Enrollment
	RegistryURL          string `json:"registry_url,omitempty"`
	ThreatModelFile      string `json:"threat_model_file,omitempty"`
	DockerfileFile       string `json:"dockerfile_file,omitempty"`
	ReportGuidelinesFile string `json:"report_guidelines_file,omitempty"`
	PatchGuidelinesFile  string `json:"patch_guidelines_file,omitempty"`
}

type skillContextLimits struct {
	// Deadline is the scan's deadline, or the default timeout from when the context was staged
	Deadline time.Time `json:"deadline"`
	// MemoryMiB is the RSS memory budget, not enforced
	MemoryMiB int `json:"memory_mib"`
	DiskMiB   int `json:"disk_mib"`
}

type scanBudget struct{ MemoryMiB, DiskMiB int }

type scanBudgetKey struct{}

func withScanBudget(ctx context.Context, b scanBudget) context.Context {
	return context.WithValue(ctx, scanBudgetKey{}, b)
}

type skillContextScrutineer struct {
	APIBase              string `json:"api_base"`             // e.g. http://127.0.0.1:8080/api
	ScanID               uint   `json:"scan_id"`              // the scan that owns this run
	Token                string `json:"token"`                // bearer for api_base
	RepoID               uint   `json:"repository_id"`        // convenience for URL building
	SkillID              uint   `json:"skill_id,omitempty"`   // the running skill
	FindingID            uint   `json:"finding_id,omitempty"` // set for finding-scoped scans
	VerificationFeedback string `json:"verification_feedback,omitempty"`
	DependentID          uint   `json:"dependent_id,omitempty"` // set on exposure scans
	// ScanRef is the git ref (branch/tag) the clone was checked out to.
	// Empty means the repository's default branch.
	ScanRef string `json:"scan_ref,omitempty"`
	// ScanSubPath scopes code analysis to a sub-folder of ./src (monorepo
	// support). Empty means the repo root. Finding-producing / code-analysis
	// skills honour it, scoping their reads and reported locations to the
	// sub-folder. Repo-wide projection skills — those whose parser writes
	// repository-level rows (see worker.repoWideProjectionKinds) — ignore it and
	// always describe the whole repository; scoping one would overwrite or wipe
	// repo-level data from a single sub-package's view (that is why repo-overview
	// runs brief against ./src, not ./src/<subpath>).
	ScanSubPath string `json:"scan_subpath,omitempty"`
	// ScanGroup identifies the parallel batch this scan belongs to. An audit
	// skill passes it to /repositories/{id}/findings?scan_group=... to read
	// what its siblings have already filed before reporting its own.
	// Empty when the scan was not launched as part of a batch.
	ScanGroup string `json:"scan_group,omitempty"`
	// ForkOrg is the GitHub organisation the fork skill stages scanned
	// repositories into. Absent when fork_org is unconfigured.
	ForkOrg string `json:"fork_org,omitempty"`
	// MetadataDir is the path inside a staging repo where scrutineer
	// metadata lives (`.scrutineer/` by default). Always written so
	// skills can build paths without re-applying the default.
	MetadataDir string `json:"metadata_dir"`
	// Limits is the resource budget for a reproduction.
	Limits *skillContextLimits `json:"scan_limits,omitempty"`
	// Rescan is present for diff-based rescans. It names the baseline and
	// staged files a diff-aware skill should read.
	Rescan *skillContextRescan `json:"rescan,omitempty"`
	// ScanConfig is the operator-authored repository guidance. It is omitted
	// entirely for repositories without a saved configuration.
	ScanConfig *repoconfig.Config `json:"scan_config,omitempty"`
	// FocusArea narrows a fan-out security-deep-dive scan to one named
	// input-processing subsystem from scan_config. The full tree stays in
	// ./src; the area is the audit's scope. Empty means normal scope.
	FocusArea   *repoconfig.FocusArea    `json:"focus_area,omitempty"`
	Exploration *skillContextExploration `json:"exploration,omitempty"`
	// OSSScanner describes the project's Anthropic OSS Scanner enrolment and
	// the maintainer files staged under ./oss_scanner/. Omitted when none.
	OSSScanner *skillContextOSSScanner `json:"oss_scanner,omitempty"`
	// Recon is the latest completed focus-area map. It is staged only for the
	// threat-model skill, which incorporates it into a complete scan-config
	// proposal without letting recon overwrite analyst configuration directly.
	Recon *skillContextRecon `json:"recon,omitempty"`
	// Novelty is a bounded host-side git history check staged for revalidate.
	// It keeps deterministic evidence separate from the model's verdict.
	Novelty *skillContextNovelty `json:"novelty,omitempty"`
	// Controls are the threat-model controls that claim to protect the
	// finding's file, resolved host-side and staged for verify. Absent when
	// the repository's threat model declares no controls.
	Controls        *skillContextControls `json:"controls,omitempty"`
	Preflight       *coverage.Preflight   `json:"preflight,omitempty"`
	AnalystFeedback []db.FindingFeedback  `json:"analyst_feedback,omitempty"`
}

type skillContextRecon struct {
	FocusAreas []repoconfig.FocusArea `json:"focus_areas"`
	Notes      []string               `json:"notes"`
}

type skillContextRescan struct {
	Mode                string `json:"mode"`
	BaseScanID          uint   `json:"base_scan_id,omitempty"`
	BaseCommit          string `json:"base_commit,omitempty"`
	HeadCommit          string `json:"head_commit,omitempty"`
	ThreatModelScanID   uint   `json:"threat_model_scan_id,omitempty"`
	DiffFile            string `json:"diff_file,omitempty"`
	ChangedFilesFile    string `json:"changed_files_file,omitempty"`
	OldThreatModelFile  string `json:"old_threat_model_file,omitempty"`
	CoverageMetadataKey string `json:"coverage_metadata_key,omitempty"`
}

// DefaultMetadataDir is the value used when scrutineer.yaml does not
// configure `metadata_dir`. Keep it scrutineer-flavoured; an operator
// who wants a consortium-flavoured directory (e.g. `.ossprey/`) sets
// metadata_dir explicitly.
const DefaultMetadataDir = ".scrutineer/"

type skillContextRepo struct {
	URL           string `json:"url"`
	HTMLURL       string `json:"html_url,omitempty"`
	Name          string `json:"name,omitempty"`
	FullName      string `json:"full_name,omitempty"`
	DefaultBranch string `json:"default_branch,omitempty"`
}

type skillContextPkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

// scanLimits computes the remaining resource budget, or the default.
func scanLimits(ctx context.Context) *skillContextLimits {
	deadline := time.Now().Add(DefaultScanTimeout)
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}
	limits := &skillContextLimits{Deadline: deadline.UTC(), MemoryMiB: DefaultScanMemoryMiB, DiskMiB: DefaultScanDiskMiB}
	if b, ok := ctx.Value(scanBudgetKey{}).(scanBudget); ok {
		if b.MemoryMiB > 0 {
			limits.MemoryMiB = b.MemoryMiB
		}
		if b.DiskMiB > 0 {
			limits.DiskMiB = b.DiskMiB
		}
	}
	return limits
}

// doSkill stages the referenced skill under the scan's workspace and invokes
// claude-code, which discovers project-level skills at ./.claude/skills and
// follows the body of the selected SKILL.md. If the skill declares an output
// file in its frontmatter metadata, the contents land in Scan.Report and,
// when output_kind is "findings", parse into Finding rows.
func (w *Worker) doSkill(ctx context.Context, scan *db.Scan, emit func(Event)) (string, error) {
	if scan.SkillID == nil {
		return "", fmt.Errorf("scan %d has no skill id", scan.ID)
	}
	var skill db.Skill
	if err := w.DB.First(&skill, *scan.SkillID).Error; err != nil {
		return "", fmt.Errorf("load skill %d: %w", *scan.SkillID, err)
	}
	scan.SkillName = skill.Name
	scan.SkillVersion = skill.Version
	if err := w.applyCandidatePrompt(scan, &skill); err != nil {
		return "", err
	}
	// Non-fatal: the in-memory scan already carries both fields and finalizeScan
	// saves the whole row at the end, so a failure here only leaves the columns
	// stale for readers watching the table while the scan runs.
	if err := w.DB.Model(scan).Updates(map[string]any{
		"skill_name":    skill.Name,
		"skill_version": skill.Version,
	}).Error; err != nil {
		w.Log.Warn("update scan skill metadata", "scan", scan.ID, "skill", skill.Name, "err", err)
	}

	// Resumes reuse the lineage path but replace agent-writable contents.
	// Only validated PoC files and the saved partial output file are carried
	// across the reset.
	workRoot := w.scanWorkRoot(scan)
	if err := validateSkillPaths(skill.Name, skill.OutputFile); err != nil {
		return "", err
	}
	if scan.Repository.IsLocal() && skill.RequiresRemote {
		return "", fmt.Errorf("skill %q requires a remote repository; cannot run on local directory", skill.Name)
	}
	// A workspace that outlived its run (a restart while a retry was already
	// queued) still holds the output file, so save it before the reset.
	if scan.SessionID != "" {
		if err := w.saveLineageReport(workspaceScanID(scan), skill.ID, emit); err != nil {
			w.Log.Warn("resume report", "scan", scan.ID, "err", err)
		}
	}
	if err := resetSkillWorkspace(workRoot, scan, &skill, emit); err != nil {
		return "", fmt.Errorf("reset work: %w", err)
	}
	restoredReport := w.restoreResumeReport(workRoot, scan, &skill, emit)
	if scan.Repository.IsLocal() {
		if err := prepareLocalSrc(scan.Repository.LocalPath(), workRoot, emit); err != nil {
			return "", fmt.Errorf("copy local source: %w", err)
		}
		scan.Commit = gitHead(filepath.Join(workRoot, "src"))
	} else {
		w.prepareNoveltyHistory(ctx, scan, &skill)
		cacheCommit, err := w.prepareSkillRepoSrc(
			ctx, scan.Repository.URL, scan.Ref, workRoot,
			RepoSrcOptions{RecurseSubmodules: skill.RecurseSubmodules, FullHistory: w.FullClone || skill.FullHistory},
			w.workspaceCapFor(skill.Name), emit,
		)
		if err != nil {
			if report, ok := w.handleCloneError(scan, err, emit); ok {
				return report, nil
			}
			return "", err
		}
		scan.Commit = cacheCommit
		if scan.IsCandidate() && scan.Commit != scan.Ref {
			return "", fmt.Errorf("candidate commit drift: resolved %s, pinned %s", scan.Commit, scan.Ref)
		}
		w.clearCloneError(scan)
	}
	if skill.Name == embeddedNativeSkillName {
		if err := stageEmbeddedNativeComponents(ctx, workRoot, scan.SubPath); err != nil {
			return "", err
		}
	}
	hardScope, err := w.prepareSkillSource(ctx, workRoot, scan, &skill, emit)
	if err != nil {
		return "", err
	}

	skillDir := w.Runner.SkillDir(workRoot, skill.Name)
	if err := w.prepareExploration(ctx, workRoot, scan); err != nil {
		return "", err
	}
	document, err := w.stageWorkspace(ctx, workRoot, skillDir, scan, &skill)
	if err != nil {
		return "", err
	}
	w.attachOSSScanner(ctx, workRoot, skillDir, scan, &skill, &document, emit)

	prompt := buildLoggedPrompt(&skill, scan.Backend)
	scan.Prompt = prompt
	w.DB.Model(scan).Update("prompt", prompt)

	sj := SkillJob{
		Repo:            scan.Repository,
		ScanID:          scan.ID,
		WorkRoot:        workRoot,
		SubPath:         scan.SubPath,
		FocusArea:       scan.FocusArea,
		Model:           scan.Model,
		Effort:          scan.Effort,
		Name:            skill.Name,
		SkillDir:        skillDir,
		OutputFile:      skill.OutputFile,
		Ref:             scan.Ref,
		MaxTurns:        w.resolveMaxTurns(skill.MaxTurns),
		AllowedTools:    skill.AllowedTools,
		SrcReady:        true,
		Profile:         scan.Profile,
		EgressPolicy:    scan.EgressPolicy,
		RequiresProfile: skill.RequiresProfile,
		restoredReport:  restoredReport,
	}
	w.applyResume(scan, &sj, emit)
	w.configureCapabilityPreflight(ctx, scan, &skill, &sj, document)
	w.configureBackendPreflight(ctx, scan, &sj, document)
	return w.runAndParseSkill(ctx, scan, &skill, sj, workRoot, hardScope, emit)
}

// runAndParseSkill runs the skill (under the scan or group cost cap when there
// is one) then validates and parses its report.
func (w *Worker) runAndParseSkill(ctx context.Context, scan *db.Scan, skill *db.Skill, sj SkillJob, workRoot string, hardScope bool, emit func(Event)) (string, error) {
	scan.CostCapped = false
	runCtx, runEmit, guard, stop, err := w.startCostGuardRun(ctx, scan, emit)
	if err != nil {
		return "", err
	}
	defer stop()
	res, err := w.runSkillWithFallback(runCtx, scan, skill, sj, workRoot, hardScope, runEmit)
	w.applySkillResult(scan, res)
	res.Report = w.dropStaleRestoredReport(scan, sj, res.Report, emit)
	if err != nil {
		guard.foldPending()
	}
	if capped, ok := errors.AsType[*groupCapError](err); ok {
		emit(Event{Kind: KindText, Text: capped.Error() + "; stopping before the first model call"})
		return "", w.markCostCapped(scan)
	}
	// A run that finished despite the trip keeps its full report.
	if err != nil && guard.Tripped() && ctx.Err() == nil {
		return w.finishCostCappedRun(ctx, skill, scan, sj, res.Report, emit)
	}
	if err != nil {
		if _, ok := errors.AsType[*MaxTurnsReachedError](err); ok && res.Report != "" {
			// Set before parsing so parseFindingsOutput's markNotObserved
			// guard sees this is a partial report; the caller records it on
			// the scan row later.
			scan.MaxTurnsHit = true
			w.parsePartialSkillReport(ctx, skill, scan, res.Report, emit)
		}
		return res.Report, err
	}

	report := res.Report
	if report != "" {
		var err error
		report, err = w.repairAndParseSkillOutput(ctx, skill, scan, sj, report, emit)
		if errors.Is(err, errCostCapped) {
			return w.finishCostCappedRun(ctx, skill, scan, sj, report, emit)
		}
		if err != nil {
			return report, err
		}
		w.auditSkillRefusals(ctx, skill, scan, sj, emit)
	}
	return report, nil
}

// runSkillWithFallback runs the skill once and, when a hard-scoped sub-package
// could not resolve its dependencies in isolation — it needs a sibling package
// that is unpublished or version-skewed — re-stages the whole repository (soft)
// and runs it again. Only a dependency-resolution signature triggers the retry;
// an ordinary build or analysis failure is left to stand as a real result. That
// failure usually surfaces in the agent's streamed narration during the run
// rather than in the final report.json (which stays valid findings), so the
// first run watches the emit stream for it as well as the returned report/error.
func (w *Worker) runSkillWithFallback(ctx context.Context, scan *db.Scan, skill *db.Skill, sj SkillJob, workRoot string, hardScope bool, emit func(Event)) (SkillResult, error) {
	// Set-once flag; the check stops after the first hit. Guarded because the
	// runner may emit from more than one goroutine (e.g. the egress sidecar
	// drain).
	var depResolveFail atomic.Bool
	capture := func(e Event) {
		if e.Text != "" && !depResolveFail.Load() && isDependencyResolutionFailure(e.Text) {
			depResolveFail.Store(true)
		}
		emit(e)
	}
	res, err := w.Runner.RunSkill(ctx, sj, capture)
	if context.Cause(ctx) == errCostCapped {
		return res, err
	}
	// A candidate keeps its baseline's scope, so it reports the failure rather than widening.
	if !hardScope || scan.ScopeMode == "soft" || scan.IsCandidate() || !dependencyResolutionFailed(depResolveFail.Load(), res, err) {
		return res, err
	}
	emit(Event{Kind: KindText, Text: "hard-scope dependency resolution failed; widening to the whole repository (soft) and retrying"})
	w.DB.Model(scan).Update("scope_mode", "soft")
	scan.ScopeMode = "soft"
	if wErr := w.reStageWholeTree(ctx, scan, skill, workRoot, emit); wErr != nil {
		w.Log.Warn("re-stage whole tree for soft fallback", "scan", scan.ID, "err", wErr)
		return res, err
	}
	return w.Runner.RunSkill(ctx, sj, emit)
}

// dependencyResolutionFailed reports whether a run failed specifically because
// its dependencies could not be resolved — detected from the streamed narration
// (streamed), the final report, or the returned error. It is the one condition
// the automatic whole-repository retry is meant to rescue.
func dependencyResolutionFailed(streamed bool, res SkillResult, err error) bool {
	if streamed || isDependencyResolutionFailure(res.Report) {
		return true
	}
	return err != nil && isDependencyResolutionFailure(err.Error())
}

// applySkillResult writes back the fields RunSkill reports about the run
// itself (as opposed to the skill's report) onto the scan row: session id
// and commit onto the in-memory struct (persisted by wrap()'s closing Save),
// and Profile/Backend to the DB immediately so a retry sees them even if the
// scan later fails hard. Provider and runner image provenance use the same
// immediate path. Called from every RunSkill call site so the fields stay in
// one place.
func (w *Worker) applySkillResult(scan *db.Scan, res SkillResult) {
	if res.SessionID != "" && res.SessionID != scan.SessionID {
		scan.SessionID = res.SessionID
	}
	if res.Commit != "" {
		scan.Commit = res.Commit
	}
	if res.Profile != "" && res.Profile != scan.Profile {
		scan.Profile = res.Profile
		w.DB.Model(scan).Update("profile", res.Profile)
	}
	if res.Backend != "" && res.Backend != scan.Backend {
		scan.Backend = res.Backend
		w.DB.Model(scan).Update("backend", res.Backend)
	}
	// A resumed scan keeps its row and may run another image, so each container
	// run replaces the version, even with an empty one it could not read.
	if res.BackendVersion != scan.BackendVersion && (res.BackendVersion != "" || res.RunnerImage != "") {
		scan.BackendVersion = res.BackendVersion
		w.DB.Model(scan).Update("backend_version", res.BackendVersion)
	}
	if res.Provider != "" && res.Provider != scan.Provider {
		scan.Provider = res.Provider
		w.DB.Model(scan).Update("provider", res.Provider)
	}
	if res.RunnerImage != "" && res.RunnerImage != scan.RunnerImage {
		scan.RunnerImage = res.RunnerImage
		w.DB.Model(scan).Update("runner_image", res.RunnerImage)
	}
	if res.RunnerImageDigest != "" && res.RunnerImageDigest != scan.RunnerImageDigest {
		scan.RunnerImageDigest = res.RunnerImageDigest
		w.DB.Model(scan).Update("runner_image_digest", res.RunnerImageDigest)
	}
}

// parsePartialSkillReport runs parseSkillOutput against a max-turns
// partial and logs on failure. The scan is already returning a
// MaxTurnsReachedError so the parse error has nowhere useful to
// propagate; logging keeps a silently-malformed partial from vanishing.
func (w *Worker) parsePartialSkillReport(ctx context.Context, skill *db.Skill, scan *db.Scan, report string, emit func(Event)) {
	if err := w.parseSkillOutput(ctx, skill, scan, report, emit); err != nil {
		w.Log.Warn("parse partial skill output after max turns", "scan", scan.ID, "skill", skill.Name, "err", err)
	}
}

func (w *Worker) repairAndParseSkillOutput(ctx context.Context, skill *db.Skill, scan *db.Scan, sj SkillJob, report string, emit func(Event)) (string, error) {
	if skill.SchemaJSON != "" {
		if detail := ValidateSkillReport(skill.Name, skill.SchemaJSON, skill.PoCField, report); detail != "" {
			repairedReport, ok, err := w.repairSchemaReport(ctx, skill, scan, sj, report, detail, emit)
			if ok {
				report = repairedReport
			}
			if err != nil {
				return report, err
			}
		}
	}
	if err := w.parseSkillOutput(ctx, skill, scan, report, emit); err != nil {
		return report, err
	}
	return report, nil
}

func (w *Worker) repairSchemaReport(ctx context.Context, skill *db.Skill, scan *db.Scan, sj SkillJob, report, detail string, emit func(Event)) (string, bool, error) {
	outputFile := skillOutputFile(skill)
	if scan.SessionID == "" {
		return "", false, nil
	}

	emit(Event{Kind: KindText, Text: fmt.Sprintf("validation: %s failed validation; asking the agent to repair it", outputFile)})
	repairJob := sj.followup()
	repairJob.ResumeSessionID = scan.SessionID
	repairJob.ResumePrompt = buildSchemaRepairPrompt(skill, detail, report)
	repairJob.MaxTurns = schemaRepairMaxTurns
	res, err := w.runFollowupSkill(ctx, scan, repairJob, emit)
	if errors.Is(err, errCostCapped) {
		// A repair cut off mid-write may be worse than the original.
		if res.Report != "" && ValidateSkillReport(skill.Name, skill.SchemaJSON, skill.PoCField, res.Report) == "" {
			return res.Report, true, err
		}
		return "", false, err
	}
	if err != nil {
		emit(Event{Kind: KindError, Text: fmt.Sprintf("validation: repair attempt for %s failed: %v; parsing original output", outputFile, err)})
		return "", false, nil
	}
	if res.Report == "" {
		emit(Event{Kind: KindError, Text: fmt.Sprintf("validation: repair attempt did not produce %s; parsing original output", outputFile)})
		return "", false, nil
	}
	if detail = ValidateSkillReport(skill.Name, skill.SchemaJSON, skill.PoCField, res.Report); detail == "" {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("validation: repaired %s validates", outputFile)})
		return res.Report, true, nil
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("validation: repaired %s still does not validate; parsing original output", outputFile)})
	return "", false, nil
}

func buildSchemaRepairPrompt(skill *db.Skill, detail, report string) string {
	outputFile := skillOutputFile(skill)
	return fmt.Sprintf(`Your previous %q skill run wrote ./%s, but it failed Scrutineer report validation against ./%s and any skill-specific report rules.

Validation errors:
%s

Rewrite only ./%s with JSON that satisfies every validation requirement above: it must validate against ./%s and comply with any skill-specific report rules. Preserve the facts from the previous run, do not restart the analysis, and do not write prose outside the JSON file.

Previous invalid ./%s:
%s`, skill.Name, outputFile, skillSchemaFile, detail, outputFile, skillSchemaFile, outputFile, truncateSchemaRepairReport(report))
}

func skillOutputFile(skill *db.Skill) string {
	if skill.OutputFile != "" {
		return skill.OutputFile
	}
	return defaultSkillOutputFile
}

func reportValidationEvent(skill *db.Skill, detail string) Event {
	return Event{Kind: KindError, Text: fmt.Sprintf("validation: %s does not pass Scrutineer report validation:\n%s", skillOutputFile(skill), detail)}
}

func truncateSchemaRepairReport(report string) string {
	report = strings.TrimSpace(report)
	if len(report) <= schemaRepairReportMaxSize {
		return report
	}
	return report[:schemaRepairReportMaxSize] + "\n... truncated ..."
}

func (w *Worker) parseSkillOutput(ctx context.Context, skill *db.Skill, scan *db.Scan, report string, emit func(Event)) (err error) {
	defer func() {
		if err != nil {
			scan.Report = report
		}
	}()
	if skill.SchemaJSON != "" {
		if detail, recoverable := reportValidationForParsing(skill, report); detail != "" {
			emit(reportValidationEvent(skill, detail))
			if w.SchemaStrict && !recoverable {
				return &SchemaValidationError{Skill: skill.Name, Detail: detail}
			}
		}
	}
	if err := w.parseSkillOutputKind(ctx, skill, scan, report, emit); err != nil {
		return err
	}
	if scan.RescanMode != db.ScanRescanModeDiff {
		if skill.Name == historySkillName {
			return applyHistoryCoverage(scan, report)
		}
		return nil
	}
	claim, hasClaim, err := extractSkillCoverageClaim(report)
	if err != nil || !hasClaim {
		return err
	}
	return applySkillCoverageClaim(scan, claim)
}

func (w *Worker) parseSkillOutputKind(ctx context.Context, skill *db.Skill, scan *db.Scan, report string, emit func(Event)) error {
	if scan.IsCandidate() {
		if skill.OutputKind != "findings" {
			return fmt.Errorf("candidate scans only support output_kind findings, got %q", skill.OutputKind)
		}
		findings, err := reportFindings(skill, scan, report, emit)
		scan.FindingsCount = len(findings)
		return err
	}
	switch skill.OutputKind {
	case "reflection":
		if skill.Name != "reflect" {
			return fmt.Errorf("reflection output is reserved for the reflect skill")
		}
		return w.parseReflectionOutput(scan, report)
	case "findings":
		return w.parseFindingsOutput(skill, scan, report, emit)
	case "maintainers":
		return w.parseMaintainersOutput(scan, report, emit)
	case "repo_metadata":
		return w.parseRepoMetadataOutput(scan, report, emit)
	case "packages":
		return w.parsePackagesOutput(ctx, scan, report, emit)
	case "advisories":
		return w.parseAdvisoriesOutput(ctx, scan, report, emit)
	case "advisory_audit":
		return w.parseAdvisoryAuditOutput(skill, scan, report, emit)
	case "dependencies":
		return w.parseDependenciesOutput(ctx, scan, report, emit)
	case "finding_dedup":
		return w.parseFindingDedupOutput(scan, report, emit)
	case "verify":
		return w.parseVerifyOutput(scan, report, emit)
	case "revalidate":
		return w.parseRevalidateOutput(scan, report, emit)
	case "critic":
		return w.parseCriticOutput(ctx, scan, report, emit)
	case "breaking_change":
		return w.parseBreakingChangeOutput(scan, report, emit)
	case "mitigation":
		return w.parseMitigationOutput(scan, report, emit)
	case "minimize":
		return w.parseMinimizeOutput(scan, report, emit)
	case "disclose":
		return w.parseDiscloseOutput(scan, report, emit)
	case "release_watch":
		return w.parseReleaseWatchOutput(scan, report, emit)
	case "subprojects":
		return w.parseSubprojectsOutput(ctx, scan, report, emit)
	case "repo_overview":
		return w.parseRepoOverviewOutput(scan, report, emit)
	case "posture":
		return w.parsePostureOutput(scan, report, emit)
	case "compliance":
		return w.parseComplianceOutput(ctx, scan, report, emit)
	case "patch":
		return w.parsePatchOutput(ctx, scan, report, emit)
	case "reattack":
		return w.parseReattackOutput(scan, report, emit)
	}
	return nil
}

func (w *Worker) handleCloneError(scan *db.Scan, err error, emit func(Event)) (string, bool) {
	var ure *RepoUnreachableError
	if scan.IsCandidate() || !errors.As(err, &ure) {
		return "", false
	}
	w.DB.Model(&db.Repository{}).Where("id = ?", scan.RepositoryID).
		Update("clone_error", ure.Error())
	emit(Event{Kind: KindText, Text: "repository unreachable, flagging"})
	report := fmt.Sprintf(`{"error":"repository unreachable","detail":%q}`, ure.Error())
	return report, true
}

func (w *Worker) clearCloneError(scan *db.Scan) {
	if scan.Repository.CloneError != "" && !scan.IsCandidate() {
		w.DB.Model(&db.Repository{}).Where("id = ?", scan.RepositoryID).
			Update("clone_error", "")
	}
}

// reportValidationForParsing keeps schema failures strict while allowing the
// verify parser to preserve a schema-valid but internally inconsistent rubric
// as ungraded after the repair loop has had its chance to fix it.
func reportValidationForParsing(skill *db.Skill, report string) (string, bool) {
	if detail := ValidateReportSchema(skill.SchemaJSON, report); detail != "" {
		return detail, false
	}
	if detail := validateReportPoC(skill.PoCField, report); detail != "" {
		return detail, false
	}
	detail := ValidateReportSemantics(skill.Name, report)
	return detail, detail != "" && skill.Name == verifySkillName
}

// parseFindingsOutput feeds the existing spec-deep parser so skill-driven
// audits surface in the Findings tab alongside the legacy claude job.
// Findings are deduped against prior scans of the same repository by
// fingerprint: a match bumps last-seen on the existing row instead of
// creating a duplicate, so analyst triage state survives a rescan (#75).
func (w *Worker) parseFindingsOutput(skill *db.Skill, scan *db.Scan, report string, emit func(Event)) error {
	_, err := w.ingestFindings(skill, scan, report, emit)
	var failOn *FailOnThresholdError
	if err == nil || errors.As(err, &failOn) {
		w.recordDeepDiveFeedbackConfirmations(skill, scan, report, emit)
	}
	return err
}

// ingestFindings is the body of parseFindingsOutput, returning the persisted
// findings with their database IDs set (dedup resolves to the existing row)
// so callers like parseAdvisoryAuditOutput can map report-local ids to rows.
func (w *Worker) ingestFindings(skill *db.Skill, scan *db.Scan, report string, emit func(Event)) ([]db.Finding, error) {
	if scan.IsCandidate() {
		return nil, db.ErrCandidateProductionWrite
	}
	findings, err := reportFindings(skill, scan, report, emit)
	if err != nil {
		return nil, err
	}
	scan.FindingsCount = len(findings)

	// VIDs hash the code at each sink and snippets excerpt it around the
	// primary location, so both can only be captured while the scanned
	// checkout is still on disk at workRoot/src.
	srcDir := filepath.Join(w.scanWorkRoot(scan), "src")
	for i := range findings {
		findings[i].VID = w.computeVID(srcDir, findings[i].Locations)
		findings[i].Snippet = readSnippet(srcDir, findings[i].Location)
	}

	worst := ""
	created, observed := 0, 0
	seenThisScan := map[string]bool{}
	for i := range findings {
		f := &findings[i]
		if db.SeverityAtLeast(f.Severity, worst) || worst == "" {
			worst = f.Severity
		}
		seenThisScan[f.Fingerprint] = true

		wasCreated, perr := w.persistFinding(scan, f)
		if perr != nil {
			if _, ok := errors.AsType[*PoCCaptureError](perr); !ok {
				return nil, perr
			}
			emit(Event{Kind: KindError, Text: perr.Error()})
			w.Log.Warn("capture PoC", "finding", f.ID, "scan", scan.ID, "err", perr)
		}
		if wasCreated {
			created++
		} else {
			observed++
		}
	}

	missed := 0
	// A diff-mode rescan looks at a slice of the repo, and a cost-capped or
	// max-turns run stopped before it could revisit everything. Neither is
	// in scope to re-observe prior findings, so absence must not drive
	// missed_count or auto-reject.
	if scan.RescanMode != db.ScanRescanModeDiff && !scan.CostCapped && !scan.MaxTurnsHit {
		missed = w.markNotObserved(scan, seenThisScan)
	}
	retracted := w.markRetracted(scan, seenThisScan)

	emit(Event{Kind: KindText, Text: fmt.Sprintf("parsed %d finding(s): %d new, %d re-observed, %d not-observed, %d retracted",
		len(findings), created, observed, missed, retracted)})

	if db.SeverityAtLeast(worst, skill.FailOn) {
		return findings, &FailOnThresholdError{Worst: worst, Threshold: skill.FailOn}
	}
	return findings, nil
}

// reportFindings returns the findings a scan's report yields, deduped and
// filtered exactly as ingestion would, without writing anything. VID and
// snippet are left empty because they need the checkout on disk.
func reportFindings(skill *db.Skill, scan *db.Scan, report string, emit func(Event)) ([]db.Finding, error) {
	rep, err := parseReport([]byte(report))
	if err != nil {
		return nil, err
	}
	findings := rep.toFindings(scan.ID, scan.RepositoryID, scan.Commit, scan.SubPath, scan.Model)
	// Grouping keeps the first entry's evidence, so stubs go before it.
	if schemaRequiresEvidence(skill.SchemaJSON) {
		findings = dropStubFindings(findings, emit)
	}
	findings = groupByFingerprint(findings, scan.SkillName)

	if skill.MinConfidence == "" {
		return findings, nil
	}
	kept := findings[:0]
	for _, f := range findings {
		if db.ConfidenceAtLeast(f.Confidence, skill.MinConfidence) {
			kept = append(kept, f)
		}
	}
	if dropped := len(findings) - len(kept); dropped > 0 {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("dropped %d finding(s) below min_confidence=%s", dropped, skill.MinConfidence)})
	}
	return kept, nil
}

// ReportFindings is reportFindings with the drop notices discarded.
func ReportFindings(skill *db.Skill, scan *db.Scan, report string) ([]db.Finding, error) {
	return reportFindings(skill, scan, report, func(Event) {})
}

// persistFinding writes one finding into the repository's finding set using
// fingerprint dedup: a match re-observes the existing row, otherwise a new row
// is created and OnFindingCreated fires. Shared by the end-of-scan report
// ingestion and the streamed concurrent-finding log. On the dedup
// branch f.ID is set to the existing row so callers can report the live id.
func (w *Worker) persistFinding(scan *db.Scan, f *db.Finding) (created bool, err error) {
	if scan.IsCandidate() {
		return false, db.ErrCandidateProductionWrite
	}
	f.LastSeenScanID = scan.ID
	f.LastSeenCommit = scan.Commit
	f.SeenCount = 1

	var existing db.Finding
	lookup := w.DB.Where("repository_id = ? AND fingerprint = ?", scan.RepositoryID, f.Fingerprint).
		Order("id").Limit(1).Find(&existing)
	if lookup.Error != nil {
		return false, fmt.Errorf("lookup existing finding: %w", lookup.Error)
	}
	if lookup.RowsAffected > 0 {
		if uerr := w.reobserveFinding(&existing, f, scan); uerr != nil {
			return false, uerr
		}
		f.ID = existing.ID
		if oerr := db.RecordFindingObservation(w.DB, db.ObservationFromFinding(scan, f)); oerr != nil {
			return false, fmt.Errorf("record finding observation: %w", oerr)
		}
		if err := w.captureFindingPoC(scan, f); err != nil {
			return false, &PoCCaptureError{err}
		}
		return false, nil
	}
	if cerr := w.DB.Create(f).Error; cerr != nil {
		return false, fmt.Errorf("save finding: %w", cerr)
	}
	if oerr := db.RecordFindingObservation(w.DB, db.ObservationFromFinding(scan, f)); oerr != nil {
		return false, fmt.Errorf("record finding observation: %w", oerr)
	}
	captureErr := w.captureFindingPoC(scan, f)
	if w.OnFindingCreated != nil {
		w.OnFindingCreated(scan, f)
	}
	if captureErr != nil {
		return true, &PoCCaptureError{captureErr}
	}
	return true, nil
}

// reobserveFinding handles the dedup branch in parseFindingsOutput:
// bump the seen-count, refresh fields that may drift between scans
// (location, VID, references), and write an `observed` history row.
// Reference and history failures are logged but not fatal; the finding
// row write itself does propagate so a real DB error stops the scan.
func (w *Worker) reobserveFinding(existing, f *db.Finding, scan *db.Scan) error {
	// The observation row, not LastSeenScanID, says whether this scan already
	// counted the finding: a sibling may have re-observed it since.
	var priorObservations int64
	if err := w.DB.Model(&db.FindingObservation{}).
		Where("finding_id = ? AND scan_id = ?", existing.ID, scan.ID).
		Count(&priorObservations).Error; err != nil {
		return fmt.Errorf("lookup finding %d observation: %w", existing.ID, err)
	}
	seenThisScan := priorObservations > 0
	// Content refresh belongs to the scan that created the row.
	ownedByThisScan := existing.ScanID == scan.ID

	seenCount := existing.SeenCount + 1
	if seenThisScan {
		seenCount = existing.SeenCount
	}
	updates := map[string]any{
		"last_seen_scan_id":   scan.ID,
		"last_seen_commit":    scan.Commit,
		"seen_count":          seenCount,
		"missed_count":        0,
		"last_missed_scan_id": 0,
		"location":            f.Location,
		"locations":           f.Locations,
	}
	if ownedByThisScan {
		// The existing row is this run's own streamed preview, which may
		// carry only the minimal fields the POST endpoint requires. The
		// final report is the authoritative full version of the same
		// finding, so parser-owned content is refreshed wholesale.
		// Cross-scan re-observation deliberately keeps existing content
		// (TestParseFindingsOutput_dedupesAcrossScans locks that in).
		maps.Copy(updates, map[string]any{
			"finding_id":   f.FindingID,
			"sinks":        f.Sinks,
			"title":        f.Title,
			"severity":     f.Severity,
			"confidence":   f.Confidence,
			"cwe":          f.CWE,
			"affected":     f.Affected,
			"reachability": f.Reachability,
			"quality_tier": f.QualityTier,
			"rule":         f.Rule,
			"anchor":       f.Anchor,
			"instance":     f.Instance,
			"trace":        f.Trace,
			"boundary":     f.Boundary,
			"validation":   f.Validation,
			"prior_art":    f.PriorArt,
			"reach":        f.Reach,
			"rating":       f.Rating,
			"dup_check":    f.DupCheck,
		})
	}

	var statusRestore string
	if existing.Status == db.FindingRejected {
		var lastStatus db.FindingHistory
		lastStatusLookup := w.DB.Where("finding_id = ? AND field = ?", existing.ID, "status").
			Order("id desc").Limit(1).Find(&lastStatus)
		if lastStatusLookup.Error != nil {
			w.Log.Warn("lookup finding status history", "finding", existing.ID, "scan", scan.ID, "err", lastStatusLookup.Error)
		} else if lastStatusLookup.RowsAffected > 0 {
			if lastStatus.Source == db.SourceSystem {
				statusRestore = lastStatus.OldValue
				updates["status"] = statusRestore
			}
		}
	}

	// Refresh the VID and snippet so they track the code as it drifts,
	// but never wipe a stored one just because this run could not capture
	// it (vid binary missing, location gone, checkout evicted).
	if f.VID != "" {
		updates["vid"] = f.VID
	}
	if f.Snippet != "" {
		updates["snippet"] = f.Snippet
	}
	// The fill runs before the counter update: it is idempotent, so a failure
	// here leaves seen_count untouched and a retry of this scan counts once.
	if !ownedByThisScan {
		if err := w.fillFindingIdentity(existing.ID, f); err != nil {
			return err
		}
	}
	if err := w.DB.Model(&db.Finding{}).Where("id = ?", existing.ID).Updates(updates).Error; err != nil {
		return fmt.Errorf("update finding %d: %w", existing.ID, err)
	}
	if err := w.upsertFindingReferences(existing.ID, f.References); err != nil {
		w.Log.Warn("upsert finding references", "finding", existing.ID, "scan", scan.ID, "err", err)
	}
	if seenThisScan {
		return nil
	}
	if err := w.DB.Create(&db.FindingHistory{
		FindingID: existing.ID,
		Field:     "observed",
		NewValue:  fmt.Sprintf("scan %d @ %s", scan.ID, scan.Commit),
		Source:    db.SourceTool,
		By:        scan.SkillName,
	}).Error; err != nil {
		w.Log.Warn("record observed-again finding history", "finding", existing.ID, "scan", scan.ID, "err", err)
	}

	if statusRestore != "" {
		if err := w.DB.Create(&db.FindingHistory{
			FindingID: existing.ID,
			Field:     "status",
			OldValue:  string(db.FindingRejected),
			NewValue:  statusRestore,
			Source:    db.SourceSystem,
			By:        "re-observed in scan",
		}).Error; err != nil {
			w.Log.Warn("record finding status reopen history", "finding", existing.ID, "scan", scan.ID, "err", err)
		}
	}

	return nil
}

// fillFindingIdentity gives a finding with no recorded identity the first one
// a later scan reports. The empty check runs in the UPDATE itself, so a
// concurrent observation cannot overwrite an identity another scan recorded.
// Rows from before the columns existed hold NULL, which counts as empty.
func (w *Worker) fillFindingIdentity(findingID uint, f *db.Finding) error {
	if f.Rule == "" && f.Anchor == "" && f.Instance == "" {
		return nil
	}
	err := w.DB.Model(&db.Finding{}).
		Where("id = ? AND COALESCE(rule, '') = '' AND COALESCE(anchor, '') = '' AND COALESCE(instance, '') = ''", findingID).
		Updates(map[string]any{"rule": f.Rule, "anchor": f.Anchor, "instance": f.Instance}).Error
	if err != nil {
		return fmt.Errorf("fill finding %d identity: %w", findingID, err)
	}
	return nil
}

// upsertFindingReferences records skill-emitted references on a re-observed
// finding. AddFindingReference keeps each URL idempotent and enriches any
// existing row with non-empty metadata from the new report.
func (w *Worker) upsertFindingReferences(findingID uint, refs []db.FindingReference) error {
	for _, r := range refs {
		if _, err := db.AddFindingReference(w.DB, findingID, r.URL, r.Tags, r.Summary); err != nil {
			return err
		}
	}
	return nil
}

// groupByFingerprint computes each finding's fingerprint and collapses
// entries that share one into a single finding whose Locations column
// carries every match position from the group (#191). Skills that
// emit one finding per match (semgrep, zizmor) hit this path when the
// same rule fires repeatedly in one file; pre-grouping skills emit
// distinct fingerprints and pass through unchanged.
func groupByFingerprint(in []db.Finding, skillName string) []db.Finding {
	out := make([]db.Finding, 0, len(in))
	idx := map[string]int{}
	for _, f := range in {
		f.Fingerprint = db.FingerprintFinding(skillName, f.SubPath, f.CWE, f.Location, f.Title)
		if i, ok := idx[f.Fingerprint]; ok {
			out[i].Locations = mergeLocations(out[i].Locations, f.Location, f.Locations)
			continue
		}
		f.Locations = mergeLocations(f.Locations, f.Location, "")
		idx[f.Fingerprint] = len(out)
		out = append(out, f)
	}
	return out
}

// mergeLocations folds extra file:line entries into a newline-joined
// set, dropping blanks and duplicates while preserving first-seen
// order so the primary entry stays at the head.
func mergeLocations(base string, more ...string) string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		for e := range strings.SplitSeq(s, "\n") {
			e = strings.TrimSpace(e)
			if e == "" || seen[e] {
				continue
			}
			seen[e] = true
			out = append(out, e)
		}
	}
	add(base)
	for _, m := range more {
		add(m)
	}
	return strings.Join(out, "\n")
}

// FailOnThresholdError is returned when a scan's findings include at
// least one at or above the skill's fail_on severity. wrap() treats it
// as a completed run (the report is saved) that is marked failed so
// the repo list shows red.
type FailOnThresholdError struct {
	Worst     string
	Threshold string
}

func (e *FailOnThresholdError) Error() string {
	return fmt.Sprintf("%s-severity finding meets fail_on=%s", e.Worst, e.Threshold)
}

// markNotObserved bumps MissedCount on open findings that this scan was
// in scope to re-observe (same repo, same skill, same subpath) but whose
// fingerprint did not appear in the scan output. Closed findings (fixed,
// published, rejected, duplicate, not_security) are left alone. Returns the
// number of rows touched so the scan log can report it.
//
// A focus-area scan only looks at its own slice of the repo, so it is not
// in scope to re-observe findings from sibling areas and never counts as a
// miss: with N parallel focus-area deep-dives each one would otherwise bump
// MissedCount on every open finding from the other N-1, which also drives
// AutoRejectMissedCount below and would auto-reject valid findings. Only
// full-repo rescans count. Finding denormalizes RepositoryID/Commit/SubPath
// from Scan but not FocusArea, and a finding can legitimately be observed
// under more than one area, so scoping the query by focus area instead is
// not available without joining back through a scan.
func (w *Worker) markNotObserved(scan *db.Scan, seen map[string]bool) int {
	if scan.FocusArea != "" || scan.SkillName == investigateSkillName {
		return 0
	}

	sameSkill := w.DB.Model(&db.Scan{}).Select("id").
		Where("repository_id = ? AND skill_name = ?", scan.RepositoryID, scan.SkillName)
	var prior []db.Finding
	w.DB.Where("repository_id = ? AND sub_path = ?", scan.RepositoryID, scan.SubPath).
		Where("scan_id IN (?)", sameSkill).
		Where("scan_id <> ?", scan.ID).
		Where("status NOT IN ?", db.ClosedFindingLifecycles).
		Find(&prior)

	missed := 0
	for _, f := range prior {
		if seen[f.Fingerprint] {
			continue
		}

		missedCount := f.MissedCount + 1
		updates := map[string]any{
			"missed_count":        missedCount,
			"last_missed_scan_id": scan.ID,
		}

		autoReject := false
		if w.AutoRejectMissedCount > 0 && missedCount >= w.AutoRejectMissedCount {
			if f.Status == db.FindingNew || f.Status == db.FindingEnriched || f.Status == db.FindingTriaged || f.Status == db.FindingReady {
				if !w.hasEverBeenReportedOrAcknowledged(f.ID) {
					autoReject = true
					updates["status"] = db.FindingRejected
				}
			}
		}

		res := w.DB.Model(&db.Finding{}).Where("id = ? AND status = ?", f.ID, f.Status).Updates(updates)
		if res.Error != nil {
			w.Log.Error("mark finding not-observed", "finding", f.ID, "err", res.Error)
			continue
		}
		if res.RowsAffected == 0 {
			continue
		}
		_ = w.DB.Create(&db.FindingHistory{
			FindingID: f.ID,
			Field:     "not_observed",
			NewValue:  fmt.Sprintf("scan %d @ %s", scan.ID, scan.Commit),
			Source:    db.SourceTool,
			By:        scan.SkillName,
		}).Error

		if autoReject {
			_ = w.DB.Create(&db.FindingHistory{
				FindingID: f.ID,
				Field:     "status",
				OldValue:  string(f.Status),
				NewValue:  string(db.FindingRejected),
				Source:    db.SourceSystem,
				By:        fmt.Sprintf("not observed in %d consecutive rescans", missedCount),
			}).Error
		}

		missed++
	}
	return missed
}

// hasEverBeenReportedOrAcknowledged checks if the finding ever reached reported or acknowledged status.
func (w *Worker) hasEverBeenReportedOrAcknowledged(findingID uint) bool {
	var count int64
	w.DB.Model(&db.FindingHistory{}).
		Where("finding_id = ? AND field = ? AND (new_value = ? OR new_value = ?)",
			findingID, "status", string(db.FindingReported), string(db.FindingAcknowledged)).
		Count(&count)
	return count > 0
}

// markRetracted flags findings this scan streamed into the concurrent-finding
// log but then left out of its final report.json. The row is kept — a sibling
// may have stood down citing it, so deleting would lose the bug from both scans
// — but a `retracted` history row records that the scan did not confirm it in
// the end, so it is no longer indistinguishable from a confirmed finding. Only
// rows this scan both created and last saw are considered; a finding a sibling
// re-observed since stays live under that sibling.
func (w *Worker) markRetracted(scan *db.Scan, seen map[string]bool) int {
	var streamed []db.Finding
	w.DB.Where("scan_id = ? AND last_seen_scan_id = ?", scan.ID, scan.ID).Find(&streamed)

	retracted := 0
	for _, f := range streamed {
		if seen[f.Fingerprint] {
			continue
		}
		if err := w.DB.Create(&db.FindingHistory{
			FindingID: f.ID,
			Field:     "retracted",
			NewValue:  fmt.Sprintf("scan %d @ %s", scan.ID, scan.Commit),
			Source:    db.SourceTool,
			By:        scan.SkillName,
		}).Error; err != nil {
			w.Log.Error("mark finding retracted", "finding", f.ID, "err", err)
			continue
		}
		retracted++
	}
	return retracted
}

// reportedMaintainer is one entry of a maintainers skill report.
type reportedMaintainer struct {
	Login    string `json:"login"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	Status   string `json:"status"`
	Evidence string `json:"evidence"`
}

// fillMissing fills missing shared profile fields; repository activity is recorded separately.
// The emptiness check sits in each UPDATE's WHERE, so a value an operator or a
// parallel scan wrote after the lookup is kept, and a failed field loses only itself.
func (rm reportedMaintainer) fillMissing(gdb *gorm.DB, id uint) error {
	var status, email, notes string
	switch rm.Status {
	case "active":
		status = string(db.MaintainerActive)
	case "inactive":
		status = string(db.MaintainerInactive)
	}
	if validEmail(rm.Email) {
		email = rm.Email
	}
	if rm.Evidence != "" {
		notes = rm.Role + ": " + rm.Evidence
	}
	var errs []error
	for _, f := range []struct{ column, unset, value string }{
		{"name", "name = ''", rm.Name},
		{"email", "email = ''", email},
		{db.MaintainerStatusColumn, "(status = '' OR status = 'unknown')", status},
		{"notes", "notes = ''", notes},
	} {
		if f.value == "" {
			continue
		}
		if err := gdb.Model(&db.Maintainer{}).Where("id = ?", id).Where(f.unset).Update(f.column, f.value).Error; err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.column, err))
		}
	}
	return errors.Join(errs...)
}

// setSubprojectChannel is best-effort: it only touches an existing subproject
// row and writes the skill-owned channel field only.
func (w *Worker) setSubprojectChannel(scan *db.Scan, path, channel string) {
	var ids []uint
	if err := w.DB.Model(&db.Subproject{}).
		Where("repository_id = ? AND path = ?", scan.RepositoryID, path).
		Pluck("id", &ids).Error; err != nil {
		w.Log.Warn("update subproject disclosure channel", "scan", scan.ID, "path", path, "err", err)
		return
	}
	for _, id := range ids {
		if err := db.SetSubprojectDisclosureChannel(w.DB, id, channel, db.SourceModel, scan.SkillName); err != nil {
			w.Log.Warn("update subproject disclosure channel", "scan", scan.ID, "path", path, "err", err)
		}
	}
}

// parseMaintainersOutput upserts Maintainer rows and links them to the
// scanned repo. Mirrors the legacy doMaintainerAnalysis logic so the
// maintainers skill and the old Go handler stay interchangeable.
func (w *Worker) parseMaintainersOutput(scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Maintainers       []reportedMaintainer `json:"maintainers"`
		DisclosureChannel string               `json:"disclosure_channel"`
		// Subprojects optionally carries a per-sub-package disclosure channel
		// for a monorepo, so a report against one gem in rails/rails routes to
		// that gem's maintainers rather than the repo-wide channel. Additive:
		// a report that omits it keeps the pre-monorepo repo-only behaviour.
		Subprojects []struct {
			Path              string `json:"path"`
			DisclosureChannel string `json:"disclosure_channel"`
		} `json:"subprojects"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse maintainers report: %w", err)
	}
	var repo db.Repository
	if err := w.DB.First(&repo, scan.RepositoryID).Error; err != nil {
		return err
	}
	// A sub-path-scoped run describes one sub-package, so it must never rewrite
	// repository-wide state: the top-level disclosure channel or the whole
	// maintainer association set. Today the skill reads repo-root files and
	// reports the whole repository even when scoped, so this changes nothing —
	// the guard is what keeps that safe if the skill is ever made sub-path-aware
	// (the scan_subpath contract at skillContextScrutineer.ScanSubPath invites
	// it), when a fragmentary report would otherwise clobber every sibling's
	// attribution through the wholesale Association.Replace below. A scoped run
	// still records its own sub-package's disclosure channel — that is the point
	// of running it.
	repoWide := scan.SubPath == ""
	if repoWide && strings.TrimSpace(result.DisclosureChannel) != "" {
		if err := db.SetDisclosureChannel(w.DB, repo.ID, result.DisclosureChannel, db.SourceModel, scan.SkillName); err != nil {
			return fmt.Errorf("update disclosure channel: %w", err)
		}
	}
	if w.MonorepoAttribution {
		for _, sp := range result.Subprojects {
			path := strings.Trim(sp.Path, "/ \t\n")
			ch := strings.TrimSpace(sp.DisclosureChannel)
			if path == "" || ch == "" {
				continue
			}
			w.setSubprojectChannel(scan, path, ch)
		}
	}
	var linked []db.Maintainer
	partial := false
	for _, rm := range result.Maintainers {
		if rm.Login == "" {
			continue
		}
		var m db.Maintainer
		if err := w.DB.Where(db.Maintainer{Login: rm.Login}).FirstOrCreate(&m).Error; err != nil {
			// m is a zero value here: nothing was found and nothing was
			// created, so there is no row to fill, record activity for or link.
			w.Log.Warn("upsert maintainer", "scan", scan.ID, "login", rm.Login, "err", err)
			partial = true
			continue
		}
		if err := rm.fillMissing(w.DB, m.ID); err != nil {
			// Only the field refresh was lost; m still identifies a row that
			// exists, so it stays in linked. Dropping it would remove a real
			// maintainer from the repository via the Replace below, which is a
			// larger loss than a stale name or note.
			w.Log.Warn("fill maintainer fields", "scan", scan.ID, "login", rm.Login, "err", err)
		}
		if repoWide {
			if err := db.RecordMaintainerActivity(w.DB, repo.ID, m.ID, rm.Status); err != nil {
				w.Log.Warn("record maintainer activity", "scan", scan.ID, "login", rm.Login, "err", err)
			}
		}
		linked = append(linked, m)
	}
	switch {
	case !repoWide:
	case partial:
		// Replace(linked) with a partial set would unlink every maintainer whose
		// lookup transiently failed. Leave the association as it was; the next
		// successful run rewrites it.
		w.Log.Warn("skipping maintainer association replace: set is partial after lookup failure",
			"scan", scan.ID, "repository", repo.ID, "resolved", len(linked))
	case len(linked) > 0:
		if err := w.DB.Model(&repo).Association("Maintainers").Replace(linked); err != nil {
			w.Log.Warn("replace repository maintainers", "scan", scan.ID, "repository", repo.ID, "err", err)
		} else if err := db.PruneMaintainerActivity(w.DB, repo.ID, linked); err != nil {
			w.Log.Warn("prune maintainer activity", "scan", scan.ID, "repository", repo.ID, "err", err)
		}
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("identified %d maintainer(s)", len(result.Maintainers))})
	return nil
}

// applyPathFilters prunes workRoot/src down to the files visible to the
// skill given its scrutineer.paths / scrutineer.ignore_paths. This is a
// scoping mechanism for performance and noise reduction, not an
// isolation boundary: symlinks within the workspace are preserved by
// the upstream copyTree, so a skill that follows one can still read
// outside the filtered tree. The builtin skip list applies whenever the
// skill has not declared scrutineer.paths; ignore_paths layers on top.
// Whole subtrees blanket-excluded by deny patterns are removed in one
// shot rather than walked file-by-file. .git is always preserved.
// Emits a one-line scan-log entry with the count when at least one file
// is removed.
func applyPathFilters(workRoot string, skill *db.Skill, emit func(Event)) error {
	return applyPathFiltersWithSkips(workRoot, skill, nil, emit)
}

// applyRepositoryPathFilters layers the repository's configured skip patterns
// on top of the skill's filters. A repository cannot use this setting to bring
// files back that a skill or the builtin skip list has excluded.
func applyRepositoryPathFilters(workRoot string, skill *db.Skill, rawConfig string, emit func(Event)) error {
	cfg, err := repoconfig.Parse(rawConfig)
	if err != nil {
		return fmt.Errorf("parse repository scan config: %w", err)
	}
	return applyPathFiltersWithSkips(workRoot, skill, cfg.Skip, emit)
}

func applyPathFiltersWithSkips(workRoot string, skill *db.Skill, repositorySkips []string, emit func(Event)) error {
	paths := skills.SplitPatterns(skill.Paths)
	ignorePaths := skills.SplitPatterns(skill.IgnorePaths)
	ignorePaths = append(ignorePaths, repositorySkips...)
	if err := stripWorkspaceAgentDirectives(workRoot, emit); err != nil {
		return err
	}
	return applyPathFiltersWithPatterns(workRoot, paths, ignorePaths, emit)
}

func stripWorkspaceAgentDirectives(workRoot string, emit func(Event)) error {
	src := filepath.Join(workRoot, "src")
	if _, err := os.Stat(src); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	// Unconditional strip of agent-instruction files (CLAUDE.md, AGENTS.md,
	// .claude/, .cursor/, ...) so a hostile repo cannot inject standing
	// instructions into the auditing agent. Runs before the paths filter
	// because scrutineer.paths bypasses BuiltinSkipPaths and must not be
	// able to opt these back in. See threatmodel.md T5.
	stripped, err := harness.StripDirectives(src)
	if err != nil {
		return fmt.Errorf("strip agent directives: %w", err)
	}
	if stripped > 0 {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("%d agent-directive item(s) stripped from ./src", stripped)})
	}
	return nil
}

func applyPathFiltersWithPatterns(workRoot string, paths, ignorePaths []string, emit func(Event)) error {
	src := filepath.Join(workRoot, "src")
	if _, err := os.Stat(src); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	excluded := 0
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == src {
			return nil
		}
		rel, relErr := filepath.Rel(src, p)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == ".git" {
				return filepath.SkipDir
			}
			if skills.DirAllExcluded(rel, paths, ignorePaths) {
				n, rmErr := removeSubtree(p)
				if rmErr != nil {
					return rmErr
				}
				excluded += n
				return filepath.SkipDir
			}
			return nil
		}
		if !skills.PathIncluded(rel, paths, ignorePaths) {
			if rmErr := os.Remove(p); rmErr != nil {
				return rmErr
			}
			excluded++
		}
		return nil
	})
	if err != nil {
		return err
	}
	if excluded > 0 {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("%d file(s) excluded by path filters", excluded)})
	}
	return nil
}

func scanFocusArea(scan *db.Scan) (*repoconfig.FocusArea, error) {
	if strings.TrimSpace(scan.FocusArea) == "" {
		return nil, nil
	}
	area, err := repoconfig.DecodeFocusAreaJSON(scan.FocusArea)
	if err != nil {
		return nil, fmt.Errorf("parse scan focus area: %w", err)
	}
	return &area, nil
}

func removeSubtree(root string) (int, error) {
	n := 0
	walkErr := filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	if walkErr != nil {
		return 0, walkErr
	}
	if err := os.RemoveAll(root); err != nil {
		return 0, err
	}
	return n, nil
}

func validateSkillPaths(name, outputFile string) error {
	if !filepath.IsLocal(name) || strings.Contains(name, "/") {
		return fmt.Errorf("skill name %q contains path separators", name)
	}
	if outputFile != "" && (outputFile != filepath.Base(outputFile) || !filepath.IsLocal(outputFile)) {
		return fmt.Errorf("skill output_file %q contains path separators", outputFile)
	}
	return nil
}

// ValidateSkillPaths exposes the same path checks production scans apply before
// staging a skill. Eval harnesses call this before invoking StageWorkspace.
func ValidateSkillPaths(name, outputFile string) error {
	return validateSkillPaths(name, outputFile)
}

// stageSkill writes the skill's files into dst so claude-code discovers them
// at ./.claude/skills/{name}. SKILL.md and schema.json are reconstructed from
// the DB; supplementary files (scripts/, references/, assets/) are copied
// from SourcePath when the skill was loaded from disk.
//
// schema.json is also written to workRoot so the `./schema.json` path every
// SKILL.md references resolves without the model having to glob for it (#221).
func stageSkill(skill *db.Skill, workRoot, dst string) error {
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(dst, dirPerm); err != nil {
		return err
	}
	skillMD := renderSkillMD(skill)
	if err := os.WriteFile(filepath.Join(dst, "SKILL.md"), []byte(skillMD), filePerm); err != nil {
		return err
	}
	if skill.SchemaJSON != "" {
		if err := os.WriteFile(filepath.Join(dst, "schema.json"), []byte(skill.SchemaJSON), filePerm); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(workRoot, "schema.json"), []byte(skill.SchemaJSON), filePerm); err != nil {
			return err
		}
	}
	if skill.SourcePath != "" && skill.Source != "ui" {
		if err := copyAux(skill.SourcePath, dst); err != nil {
			return fmt.Errorf("copy aux files: %w", err)
		}
		if err := mirrorScripts(skill.SourcePath, workRoot); err != nil {
			return fmt.Errorf("mirror scripts: %w", err)
		}
	}
	return nil
}

// mirrorScripts copies the skill's scripts/ directory (if any) to
// workRoot/scripts/ so the `bash scripts/foo.sh` / `python3 scripts/foo.py`
// instructions every SKILL.md uses resolve from the workspace root on the
// first try, without the model having to glob for them. Same pattern as
// schema.json (#221). The destination is cleared first so a retry after a
// skill edit doesn't run a mix of old and new scripts.
func mirrorScripts(src, workRoot string) error {
	srcScripts := filepath.Join(src, "scripts")
	info, err := os.Stat(srcScripts)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return nil
	}
	dst := filepath.Join(workRoot, "scripts")
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	return CopyTree(srcScripts, dst)
}

// renderSkillMD rebuilds a SKILL.md from the stored fields. The frontmatter
// is re-serialised rather than preserved verbatim so UI edits round-trip
// cleanly; order is not preserved but the spec doesn't require it.
func renderSkillMD(skill *db.Skill) string {
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "name: %s\n", skill.Name)
	fmt.Fprintf(&b, "description: %s\n", oneLine(skill.Description))
	if skill.License != "" {
		fmt.Fprintf(&b, "license: %s\n", oneLine(skill.License))
	}
	if skill.Compatibility != "" {
		fmt.Fprintf(&b, "compatibility: %s\n", oneLine(skill.Compatibility))
	}
	if skill.AllowedTools != "" {
		fmt.Fprintf(&b, "allowed-tools: %s\n", skill.AllowedTools)
	}
	if skill.Metadata != "" {
		fmt.Fprintf(&b, "metadata_json: %s\n", oneLine(skill.Metadata))
	}
	b.WriteString("---\n\n")
	b.WriteString(skill.Body)
	if !strings.HasSuffix(skill.Body, "\n") {
		b.WriteString("\n")
	}
	return b.String()
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

// stageImportPayload writes ingest input or a reflection snapshot at
// import/report. Scans without a payload stage nothing.
func stageImportPayload(workRoot string, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	dir := filepath.Join(workRoot, "import")
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report"), payload, filePerm)
}

// metadataDir returns the per-staging-repo metadata directory the
// worker should hand to skills. Empty config falls back to the default
// so callers never have to repeat the constant.
func (w *Worker) metadataDir() string {
	if w.MetadataDir == "" {
		return DefaultMetadataDir
	}
	return w.MetadataDir
}

func buildSkillContext(
	apiBase, forkOrg, metadataDir string,
	scan *db.Scan,
	repo *db.Repository,
	recon *skillContextRecon,
	novelty *skillContextNovelty,
	controls *skillContextControls,
	limits *skillContextLimits,
) (skillContext, error) {
	ctx := skillContext{
		Repository: skillContextRepo{
			URL:           repo.URL,
			HTMLURL:       repo.HTMLURL,
			Name:          repo.Name,
			FullName:      repo.FullName,
			DefaultBranch: repo.DefaultBranch,
		},
		Scrutineer: skillContextScrutineer{
			APIBase:     apiBase,
			ScanID:      scan.ID,
			Token:       scan.APIToken,
			RepoID:      scan.RepositoryID,
			ForkOrg:     forkOrg,
			MetadataDir: metadataDir,
			Limits:      limits,
		},
	}
	config, err := repoconfig.Parse(repo.ScanConfig)
	if err != nil {
		return skillContext{}, fmt.Errorf("parse repository scan config: %w", err)
	}
	if !config.Empty() {
		ctx.Scrutineer.ScanConfig = &config
	}
	focusArea, err := scanFocusArea(scan)
	if err != nil {
		return skillContext{}, fmt.Errorf("parse scan focus area: %w", err)
	}
	ctx.Scrutineer.FocusArea = focusArea
	if scan.ExplorationMode != "" {
		ctx.Scrutineer.Exploration = &skillContextExploration{Mode: scan.ExplorationMode, Path: scan.ExplorationPath}
	}
	ctx.Scrutineer.Recon = recon
	ctx.Scrutineer.Novelty = novelty
	ctx.Scrutineer.Controls = controls
	if scan.SkillName == verifySkillName && scan.FindingID != nil {
		feedback, err := verification.NormalizeFeedback(scan.VerificationFeedback)
		if err != nil {
			return skillContext{}, err
		}
		ctx.Scrutineer.VerificationFeedback = feedback
	}
	if scan.SkillID != nil {
		ctx.Scrutineer.SkillID = *scan.SkillID
	}
	if scan.FindingID != nil {
		ctx.Scrutineer.FindingID = *scan.FindingID
	}
	if scan.DependentID != nil {
		ctx.Scrutineer.DependentID = *scan.DependentID
	}
	if scan.Ref != "" {
		ctx.Scrutineer.ScanRef = scan.Ref
	}
	if scan.SubPath != "" {
		ctx.Scrutineer.ScanSubPath = scan.SubPath
	}
	if scan.ScanGroup != "" {
		ctx.Scrutineer.ScanGroup = scan.ScanGroup
	}
	if scan.RescanMode == db.ScanRescanModeDiff {
		rc := &skillContextRescan{
			Mode:                db.ScanRescanModeDiff,
			BaseCommit:          scan.DiffBaseCommit,
			HeadCommit:          scan.Commit,
			DiffFile:            "diff.patch",
			ChangedFilesFile:    "changed_files.json",
			CoverageMetadataKey: coverage.ReportMetadataKey,
		}
		if scan.DiffBaseScanID != nil {
			rc.BaseScanID = *scan.DiffBaseScanID
		}
		if scan.DiffThreatModelScanID != nil {
			rc.ThreatModelScanID = *scan.DiffThreatModelScanID
			rc.OldThreatModelFile = "old_threat_model.json"
		}
		ctx.Scrutineer.Rescan = rc
	}
	return ctx, nil
}

// stageWorkspace writes everything other than ./src into the scan
// workspace: context.json, an optional recon context for threat-model, the
// operator's threat-model override, the skill bundle under .claude/skills/{name}/,
// and any import payload.
// Pulled out of doSkill to keep that function under the gocognit
// threshold; the error wrapping stays here so failures still name the
// staging step.
func (w *Worker) stageWorkspace(ctx context.Context, workRoot, skillDir string, scan *db.Scan, skill *db.Skill) (skillContext, error) {
	recon, err := w.reconContext(scan, skill)
	if err != nil {
		return skillContext{}, err
	}
	novelty, err := w.noveltyContext(ctx, workRoot, scan, skill)
	if err != nil {
		return skillContext{}, err
	}
	controls, err := w.controlsContext(scan, skill)
	if err != nil {
		return skillContext{}, err
	}
	feedback, err := w.findingFeedback(ctx, workRoot, scan, skill)
	if err != nil {
		return skillContext{}, err
	}
	if err := w.stageFindingPoC(workRoot, scan, skill); err != nil {
		return skillContext{}, fmt.Errorf("stage PoC: %w", err)
	}
	model, err := w.activeThreatModel(scan.RepositoryID, scan.Repository.ThreatModel, skill.Name)
	if err != nil {
		return skillContext{}, fmt.Errorf("filter promoted feedback: %w", err)
	}
	if scan.SubPath == "" && scan.ExplorationMode != ExplorationRandomDig {
		scan.StagedThreatModelSHA256 = textDigest(model)
	}
	if err := w.checkCandidateThreatModel(scan); err != nil {
		return skillContext{}, err
	}
	staged := *scan
	staged.Repository.ThreatModel = model
	return stageWorkspaceWithInputs(
		workRoot, skillDir, w.apiBaseFor(skill.Name), w.ForkOrg, w.metadataDir(), &staged, skill, recon, novelty, controls, feedback,
		scanLimits(ctx),
	)
}

// checkCandidateThreatModel fails a candidate whose staged threat model differs
// from its baseline's, which a threat-model scan or a feedback promotion
// landing while the candidate was queued would cause.
func (w *Worker) checkCandidateThreatModel(scan *db.Scan) error {
	if !scan.IsCandidate() {
		return nil
	}
	var baseline db.Scan
	if err := w.DB.Select("staged_threat_model_sha256").First(&baseline, *scan.CandidateOfScanID).Error; err != nil {
		return fmt.Errorf("load candidate baseline %d: %w", *scan.CandidateOfScanID, err)
	}
	if baseline.StagedThreatModelSHA256 != scan.StagedThreatModelSHA256 {
		return fmt.Errorf("candidate threat model drift: staged %q, baseline staged %q", scan.StagedThreatModelSHA256, baseline.StagedThreatModelSHA256)
	}
	return nil
}

// StageWorkspace writes the workspace side files shared by production skill
// scans and evals: context.json, an optional threat-model override, the
// rendered skill bundle, and optional import payloads. Production adds recon
// context for threat-model in Worker.stageWorkspace.
func StageWorkspace(workRoot, skillDir, apiBase, forkOrg, metadataDir string, scan *db.Scan, skill *db.Skill) error {
	_, err := stageWorkspaceWithInputs(workRoot, skillDir, apiBase, forkOrg, metadataDir, scan, skill, nil, nil, nil, nil, scanLimits(context.Background()))
	return err
}

func stageWorkspaceWithInputs(
	workRoot, skillDir, apiBase, forkOrg, metadataDir string,
	scan *db.Scan,
	skill *db.Skill,
	recon *skillContextRecon,
	novelty *skillContextNovelty,
	controls *skillContextControls,
	feedback []db.FindingFeedback,
	limits *skillContextLimits,
) (skillContext, error) {
	if scan.ExplorationMode != "" {
		return stageExploratoryWorkspace(workRoot, skillDir, apiBase, scan, skill, limits)
	}
	if err := stageSkill(skill, workRoot, skillDir); err != nil {
		return skillContext{}, fmt.Errorf("stage skill: %w", err)
	}
	document, err := buildSkillContext(apiBase, forkOrg, metadataDir, scan, &scan.Repository, recon, novelty, controls, limits)
	if err != nil {
		return skillContext{}, fmt.Errorf("build context: %w", err)
	}
	document.Scrutineer.AnalystFeedback = feedback
	if err := writeSkillContext(workRoot, skillDir, document); err != nil {
		return skillContext{}, fmt.Errorf("stage context: %w", err)
	}
	if err := stageThreatModel(workRoot, scan.SubPath, scan.Repository.ThreatModel); err != nil {
		return skillContext{}, fmt.Errorf("stage threat model: %w", err)
	}
	if err := stageImportPayload(workRoot, scan.ImportPayload); err != nil {
		return skillContext{}, fmt.Errorf("stage import payload: %w", err)
	}
	return document, nil
}

func (w *Worker) reconContext(scan *db.Scan, skill *db.Skill) (*skillContextRecon, error) {
	if skill.Name != threatModelSkillName {
		return nil, nil
	}
	if scan.ScanGroup != "" {
		reconScan, found, err := latestReconScan(w.reconScanQuery(scan).Where("scan_group = ?", scan.ScanGroup))
		if err != nil {
			return nil, fmt.Errorf("load grouped recon report: %w", err)
		}
		if found {
			return w.parseReconContext(reconScan)
		}
	}
	reconScan, found, err := latestReconScan(w.reconScanQuery(scan))
	if err != nil {
		return nil, fmt.Errorf("load recon report: %w", err)
	}
	if !found {
		return nil, nil
	}
	return w.parseReconContext(reconScan)
}

func (w *Worker) reconScanQuery(scan *db.Scan) *gorm.DB {
	return w.DB.Select("id, report, skill_id").
		Where("repository_id = ? AND skill_name = ? AND status = ? AND sub_path = ? AND ref = ? AND report <> ''",
			scan.RepositoryID, reconSkillName, db.ScanDone, scan.SubPath, scan.Ref)
}

func latestReconScan(query *gorm.DB) (db.Scan, bool, error) {
	var scan db.Scan
	err := query.Order("id DESC").First(&scan).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return db.Scan{}, false, nil
	}
	return scan, err == nil, err
}

func (w *Worker) parseReconContext(reconScan db.Scan) (*skillContextRecon, error) {
	if reconScan.SkillID == nil {
		w.Log.Warn("ignore recon report without skill", "scan", reconScan.ID)
		return nil, nil
	}
	var reconSkill db.Skill
	if err := w.DB.Select("schema_json").First(&reconSkill, *reconScan.SkillID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			w.Log.Warn("ignore recon report for missing skill", "scan", reconScan.ID, "skill", *reconScan.SkillID)
			return nil, nil
		}
		return nil, fmt.Errorf("load recon schema: %w", err)
	}
	report, err := parseReconReport(reconSkill.Name, reconSkill.SchemaJSON, reconSkill.PoCField, reconScan.Report)
	if err != nil {
		w.Log.Warn("ignore invalid recon report", "scan", reconScan.ID, "err", err)
		return nil, nil
	}
	return report, nil
}

func parseReconReport(skillName, schema, pocField, raw string) (*skillContextRecon, error) {
	if detail := ValidateSkillReport(skillName, schema, pocField, raw); detail != "" {
		return nil, errors.New(detail)
	}
	var report skillContextRecon
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		return nil, err
	}
	configRaw, err := json.Marshal(repoconfig.Config{FocusAreas: report.FocusAreas})
	if err != nil {
		return nil, err
	}
	_, config, err := repoconfig.Normalise(string(configRaw))
	if err != nil {
		return nil, err
	}
	report.FocusAreas = config.FocusAreas
	return &report, nil
}

// stageThreatModel writes the repository's stored threat model to
// ./threat_model.json so skills can load it in preference to fetching the
// latest threat-model scan from the API. The stored model comes from the
// latest root default-branch threat-model scan or a workbench edit. No-op
// when none is stored yet, and for subpath-scoped scans: the model
// describes the repository root, and the staged file would take precedence
// over anything the skill derives from the subproject itself.
func stageThreatModel(workRoot, subPath, model string) error {
	if model == "" || subPath != "" {
		return nil
	}
	return os.WriteFile(filepath.Join(workRoot, "threat_model.json"), []byte(model), filePerm)
}

// copyAux copies every top-level entry in src other than SKILL.md and
// schema.json (which are staged from the DB row) into dst, recursively.
// Delegates to copyTree so symlink and permission handling lives in one
// place; this preserves scripts/ and references/ for skills that bundle
// them.
func copyAux(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if name == "SKILL.md" || name == "schema.json" {
			continue
		}
		if err := CopyTree(filepath.Join(src, name), filepath.Join(dst, name)); err != nil {
			return err
		}
	}
	return nil
}
