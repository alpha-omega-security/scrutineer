package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	mavenpom "github.com/git-pkgs/pom"
	"github.com/git-pkgs/sbom"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"scrutineer/internal/db"
	"scrutineer/internal/verification"
)

const insertBatchSize = 50

// Longer than SQLite's busy_timeout, so an attempt that waits it out can
// still be replayed.
const ingestWriteTimeout = 15 * time.Second

// ingestTransaction may run write more than once: rows it inserts must be
// copied per attempt so a replay does not reuse ids from a rolled-back one.
func (w *Worker) ingestTransaction(ctx context.Context, scan *db.Scan, operation string, write func(*gorm.DB) error) error {
	return db.WriteTransaction(ctx, w.DB, ingestWriteTimeout, w.scanTransactionLog(scan, operation), write)
}

const (
	findingDedupSkill    = "finding-dedup"
	verifySkillName      = "verify"
	minimizeSkillName    = "minimize"
	criticSkillName      = "critic"
	investigateSkillName = "investigate"
)

type verifyOutput struct {
	Status     string                   `json:"status"`
	AttackTree *verification.AttackTree `json:"attack_tree"`
	Preflight  struct {
		Classification string `json:"classification"`
		Justification  string `json:"justification"`
	} `json:"preflight"`
	Reproducer string `json:"reproducer"`
	Evidence   string `json:"evidence"`
	Notes      string `json:"notes"`
}

type criticOutput struct {
	ProductionViability string `json:"production_viability"`
	SourceState         string `json:"source_state"`
	Reason              string `json:"reason"`
	AttackerPosition    string `json:"attacker_position"`
	Impact              string `json:"impact"`
	Likelihood          string `json:"likelihood"`
	AppliedAdjustments  *[]any `json:"applied_adjustments"`
}

// parseRepoMetadataOutput updates the Repository columns that previously
// came from the metadata Go handler. Shape matches the subset of
// repos.ecosyste.ms fields scrutineer actually uses; the skill picks them
// out of the upstream response so the schema does not couple us to the
// exact upstream field names.
func (w *Worker) parseRepoMetadataOutput(scan *db.Scan, report string, emit func(Event)) error {
	var m struct {
		FullName      string   `json:"full_name"`
		Owner         string   `json:"owner"`
		Description   string   `json:"description"`
		DefaultBranch string   `json:"default_branch"`
		Languages     []string `json:"languages"`
		License       string   `json:"license"`
		Stars         int      `json:"stars"`
		Forks         int      `json:"forks"`
		Archived      bool     `json:"archived"`
		PushedAt      string   `json:"pushed_at"`
		HTMLURL       string   `json:"html_url"`
		IconURL       string   `json:"icon_url"`
	}
	if err := json.Unmarshal([]byte(report), &m); err != nil {
		return fmt.Errorf("parse repo_metadata: %w", err)
	}
	updates := map[string]any{
		"metadata":   report,
		"fetched_at": time.Now(),
	}
	if m.FullName != "" {
		updates["full_name"] = m.FullName
	}
	if m.Owner != "" {
		updates["owner"] = m.Owner
	}
	if m.Description != "" {
		updates["description"] = m.Description
	}
	if m.DefaultBranch != "" {
		updates["default_branch"] = m.DefaultBranch
	}
	if len(m.Languages) > 0 {
		updates["languages"] = strings.Join(m.Languages, ", ")
	}
	if m.License != "" {
		updates["license"] = m.License
	}
	updates["stars"] = m.Stars
	updates["forks"] = m.Forks
	updates["archived"] = m.Archived
	if t, ok := parseTimeField(emit, "pushed_at", m.PushedAt); ok {
		updates["pushed_at"] = t
	}
	if u := safeURL(m.HTMLURL); u != "" {
		updates["html_url"] = u
	}
	if u := safeURL(m.IconURL); u != "" {
		updates["icon_url"] = u
	}
	if err := w.DB.Model(&db.Repository{}).Where("id = ?", scan.RepositoryID).Updates(updates).Error; err != nil {
		return fmt.Errorf("update repository: %w", err)
	}
	emit(Event{Kind: KindText, Text: "updated repository metadata"})
	return nil
}

// safeURL returns u trimmed when it carries an http or https scheme, else
// empty. Applied to model-emitted URLs (html_url, icon_url) before they
// reach the database so a hostile metadata response cannot land a
// javascript: or data: URI that the templates then render as a clickable
// link (T7 in threatmodel.md).
func safeURL(u string) string {
	u = strings.TrimSpace(u)
	if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		return u
	}
	return ""
}

// parsePackagesOutput replaces Package rows for the scan's repository. We
// delete all existing rows and insert whatever the skill produced, mirroring
// the old Go handler which did the same: packages are a projection of the
// upstream registry state, not an incrementally grown set.
func (w *Worker) parsePackagesOutput(ctx context.Context, scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Packages []struct {
			Name                 string `json:"name"`
			Ecosystem            string `json:"ecosystem"`
			PURL                 string `json:"purl"`
			Licenses             string `json:"licenses"`
			LatestVersion        string `json:"latest_version"`
			VersionsCount        int    `json:"versions_count"`
			Downloads            int64  `json:"downloads"`
			DependentPackages    int    `json:"dependent_packages"`
			DependentRepos       int    `json:"dependent_repos"`
			RegistryURL          string `json:"registry_url"`
			LatestReleaseAt      string `json:"latest_release_at"`
			DependentPackagesURL string `json:"dependent_packages_url"`
			Metadata             any    `json:"metadata"`
			RiskFlags            []struct {
				ID string `json:"id"`
				// Evidence is not stored on the row; it stays in scan.Report
				// so the analyst sees why a flag was raised without a second
				// JSON column to keep in sync.
				Evidence string `json:"evidence"`
			} `json:"risk_flags"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse packages: %w", err)
	}
	rows := make([]db.Package, 0, len(result.Packages))
	for _, p := range result.Packages {
		row := db.Package{
			RepositoryID:         scan.RepositoryID,
			Name:                 p.Name,
			Ecosystem:            db.EcosystemType(p.PURL, p.Ecosystem),
			PURL:                 p.PURL,
			Licenses:             p.Licenses,
			LatestVersion:        p.LatestVersion,
			VersionsCount:        p.VersionsCount,
			Downloads:            p.Downloads,
			DependentPackages:    p.DependentPackages,
			DependentRepos:       p.DependentRepos,
			RegistryURL:          p.RegistryURL,
			DependentPackagesURL: p.DependentPackagesURL,
		}
		if t, ok := parseTimeField(emit, "latest_release_at", p.LatestReleaseAt); ok {
			row.LatestReleaseAt = &t
		}
		if p.Metadata != nil {
			if b, err := json.Marshal(p.Metadata); err == nil {
				row.Metadata = string(b)
			}
		}
		flagIDs := make([]string, 0, len(p.RiskFlags))
		for _, f := range p.RiskFlags {
			flagIDs = append(flagIDs, f.ID)
		}
		row.RiskFlags = joinPackageRiskFlags(emit, p.Name, row.Ecosystem, flagIDs)
		rows = append(rows, row)
	}
	// Replace the prior row set atomically: a failed insert after the
	// delete would otherwise leave the repository with zero packages
	// until the next successful scan.
	if err := w.ingestTransaction(ctx, scan, "ingest_packages", func(tx *gorm.DB) error {
		if err := tx.Where("repository_id = ?", scan.RepositoryID).Delete(&db.Package{}).Error; err != nil {
			return fmt.Errorf("delete old packages: %w", err)
		}
		if len(rows) > 0 {
			batch := slices.Clone(rows)
			if err := tx.CreateInBatches(&batch, insertBatchSize).Error; err != nil {
				return fmt.Errorf("save packages: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("saved %d package(s)", len(rows))})
	w.reconcileSubprojectLinksIfEnabled(scan.RepositoryID)
	return nil
}

// joinPackageRiskFlags validates the risk-flag ids the skill reported for one
// package and returns them in the comma-joined form Package.RiskFlags stores.
// It is the write side of db.PackageRiskFlags, which splits the column back
// into ids on read.
//
// An unknown id is dropped with a warning rather than failing the scan: the
// rest of the package row is still accurate, while a model inventing a
// sixth flag name should not cost the repository its whole package set.
func joinPackageRiskFlags(emit func(Event), name, ecosystem string, ids []string) string {
	kept, dropped := db.NormalisePackageRiskFlags(ids)
	if len(dropped) > 0 {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("packages: dropping unknown risk flag(s) %s for %s (%s)", strings.Join(dropped, ", "), name, ecosystem)})
	}
	return strings.Join(kept, ",")
}

// parseAdvisoriesOutput replaces Advisory rows for the scan's repository.
func (w *Worker) parseAdvisoriesOutput(ctx context.Context, scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Advisories []struct {
			UUID           string  `json:"uuid"`
			URL            string  `json:"url"`
			Title          string  `json:"title"`
			Description    string  `json:"description"`
			Severity       string  `json:"severity"`
			CVSSScore      float64 `json:"cvss_score"`
			Classification string  `json:"classification"`
			Packages       string  `json:"packages"`
			PublishedAt    string  `json:"published_at"`
			WithdrawnAt    string  `json:"withdrawn_at"`
		} `json:"advisories"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse advisories: %w", err)
	}
	rows := make([]db.Advisory, 0, len(result.Advisories))
	for _, a := range result.Advisories {
		row := db.Advisory{
			RepositoryID:   scan.RepositoryID,
			UUID:           a.UUID,
			URL:            a.URL,
			Title:          a.Title,
			Description:    a.Description,
			Severity:       a.Severity,
			CVSSScore:      a.CVSSScore,
			Classification: a.Classification,
			Packages:       a.Packages,
		}
		if t, ok := parseTimeField(emit, "published_at", a.PublishedAt); ok {
			row.PublishedAt = &t
		}
		if t, ok := parseTimeField(emit, "withdrawn_at", a.WithdrawnAt); ok {
			row.WithdrawnAt = &t
		}
		rows = append(rows, row)
	}
	// Replace the prior row set atomically so a failed insert can't leave
	// the repository with zero advisories.
	if err := w.ingestTransaction(ctx, scan, "ingest_advisories", func(tx *gorm.DB) error {
		if err := tx.Where("repository_id = ?", scan.RepositoryID).Delete(&db.Advisory{}).Error; err != nil {
			return fmt.Errorf("delete old advisories: %w", err)
		}
		if len(rows) > 0 {
			batch := slices.Clone(rows)
			if err := tx.CreateInBatches(&batch, insertBatchSize).Error; err != nil {
				return fmt.Errorf("save advisories: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("saved %d advisor(ies)", len(rows))})
	w.reconcileSubprojectLinksIfEnabled(scan.RepositoryID)
	return nil
}

// parseAdvisoryAuditOutput ingests an advisory-deep-dive report: the findings
// pass first, with the exact semantics of output_kind=findings, then one
// AdvisoryAudit row per per-advisory verdict, resolving report-local finding
// ids ("F001") to the created or re-observed Finding rows. Ids dropped by the
// min_confidence/report_on filters resolve to nothing and are skipped, so an
// audit keeps its verdict even when its supporting finding was filtered.
func (w *Worker) parseAdvisoryAuditOutput(skill *db.Skill, scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Audits []struct {
			AdvisoryUUID string   `json:"advisory_uuid"`
			Status       string   `json:"status"`
			Evidence     string   `json:"evidence"`
			FindingIDs   []string `json:"finding_ids"`
		} `json:"audits"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse advisory audits: %w", err)
	}
	seen := make(map[string]bool, len(result.Audits))
	for _, a := range result.Audits {
		uuid := strings.TrimSpace(a.AdvisoryUUID)
		if uuid == "" {
			return fmt.Errorf("advisory audit with empty advisory_uuid")
		}
		if !db.AdvisoryAuditStatuses[a.Status] {
			return fmt.Errorf("unknown advisory audit status %q for %s", a.Status, a.AdvisoryUUID)
		}
		// Downstream readers keep the newest row per advisory, so a report
		// carrying two verdicts for one advisory would silently pick one.
		if seen[uuid] {
			return fmt.Errorf("duplicate advisory audit for %s", uuid)
		}
		seen[uuid] = true
	}

	// ingestFindings persists the findings before reporting fail_on, and the
	// pipeline treats that error as "finalized with findings committed" (see
	// maybeFireScanFinalized). The audit rows must land on that path too,
	// otherwise exactly the runs that find a threshold-severity bypass lose
	// their verdicts.
	findings, ingestErr := w.ingestFindings(skill, scan, report, emit)
	if ingestErr != nil {
		if _, failOn := errors.AsType[*FailOnThresholdError](ingestErr); !failOn {
			return ingestErr
		}
	}
	idByReportID := make(map[string]uint, len(findings))
	for _, f := range findings {
		idByReportID[f.FindingID] = f.ID
	}

	rows := make([]db.AdvisoryAudit, 0, len(result.Audits))
	for _, a := range result.Audits {
		var ids []string
		for _, rid := range a.FindingIDs {
			if dbID, ok := idByReportID[rid]; ok {
				ids = append(ids, strconv.FormatUint(uint64(dbID), 10))
			}
		}
		rows = append(rows, db.AdvisoryAudit{
			RepositoryID: scan.RepositoryID,
			ScanID:       scan.ID,
			AdvisoryUUID: strings.TrimSpace(a.AdvisoryUUID),
			Status:       a.Status,
			Evidence:     a.Evidence,
			FindingIDs:   strings.Join(ids, ","),
			Commit:       scan.Commit,
		})
	}
	if len(rows) > 0 {
		if err := w.DB.CreateInBatches(&rows, insertBatchSize).Error; err != nil {
			return fmt.Errorf("save advisory audits: %w", err)
		}
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("recorded %d advisory audit verdict(s)", len(rows))})
	return ingestErr
}

// parseDependenciesOutput consumes the versioned envelope emitted by
// skills/dependencies/scripts/index.sh. The inventory section replaces
// Dependency rows for the scan's repository; the sbom section becomes a
// generated SBOMUpload snapshot with Current moved to it. Per-package
// registry lookups (licences, vulnerabilities, latest-version, deprecation)
// are not part of the envelope; scrutineer performs those once per package
// outside the scan.
func (w *Worker) parseDependenciesOutput(ctx context.Context, scan *db.Scan, report string, emit func(Event)) error {
	var env dependencyEnvelope
	if err := json.Unmarshal([]byte(report), &env); err != nil {
		return fmt.Errorf("parse dependencies: %w", err)
	}

	// Dependency rows and the Current snapshot are whole-repo projections; a
	// sub-path-scoped scan sees only one sub-package's manifests and would
	// otherwise wipe the full-repo set and mark a partial SBOM as current.
	// scanScopeHard keeps this skill whole-tree (repoWideProjectionKinds) so
	// SubPath is normally empty here; this guard is the parseMaintainersOutput-
	// style belt-and-braces for a scan that reaches the parser scoped anyway.
	// Per-sub-package snapshots are deferred until SBOMUpload/Dependency are
	// keyed on sub-path.
	if scan.SubPath != "" {
		emit(Event{Kind: KindText, Text: "subpath scan: repo-level dependency rows and SBOM snapshot unchanged"})
		return nil
	}

	inv := env.Analyses.Inventory
	replaceInventory := inv.Status == analysisOK
	if !replaceInventory {
		// The prior row set stays: an errored, or entirely missing, inventory
		// section says nothing about what the repository depends on, so
		// replacing it with an empty set would be data loss. Missing arises
		// from the SKILL.md fallback shape for a wholesale script failure,
		// {"schema_version":1,"analyses":{},"error":...}. Mirrors the sbom
		// section, where up == nil leaves the previous Current snapshot in
		// place. The sbom section is still applied below since it reports
		// its own status independently.
		reason := inv.Error
		if inv.Status == "" {
			reason = "no inventory section in report"
		}
		emit(Event{Kind: KindText, Text: "inventory failed, prior dependency rows kept: " + reason})
	}
	w.resolveMavenDependencyRequirements(scan, inv.Result, emit)
	rows := dependencyRows(scan.RepositoryID, inv.Result)

	up, sbomErr := buildGeneratedSBOM(scan, env)
	if sbomErr != nil {
		// A malformed sbom section should not discard a valid inventory.
		emit(Event{Kind: KindText, Text: "sbom section skipped: " + sbomErr.Error()})
	}

	// Replace the prior row set and move the Current flag atomically so a
	// failed insert can't leave the repository with zero dependencies or
	// two current snapshots.
	if err := w.ingestTransaction(ctx, scan, "ingest_dependencies", func(tx *gorm.DB) error {
		if replaceInventory {
			if err := tx.Where("repository_id = ?", scan.RepositoryID).Delete(&db.Dependency{}).Error; err != nil {
				return fmt.Errorf("delete old dependencies: %w", err)
			}
			if len(rows) > 0 {
				batch := slices.Clone(rows)
				if err := tx.CreateInBatches(&batch, insertBatchSize).Error; err != nil {
					return fmt.Errorf("save dependencies: %w", err)
				}
			}
		}
		if up != nil {
			if err := tx.Model(&db.SBOMUpload{}).
				Where("repository_id = ? AND origin = ? AND current = ?",
					scan.RepositoryID, db.SBOMOriginGenerated, true).
				Update("current", false).Error; err != nil {
				return fmt.Errorf("clear current snapshot: %w", err)
			}
			snapshot := *up
			snapshot.Packages = slices.Clone(up.Packages)
			if err := tx.Session(&gorm.Session{CreateBatchSize: insertBatchSize}).Create(&snapshot).Error; err != nil {
				return fmt.Errorf("save generated sbom: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}

	summary := "prior dependency rows kept"
	if replaceInventory {
		summary = fmt.Sprintf("saved %d dependenc(ies)", len(rows))
	}
	if up != nil {
		summary += fmt.Sprintf(", %d resolved component(s) at %s", up.PackageCount, shortCommit(up.Commit))
	}
	emit(Event{Kind: KindText, Text: summary})
	return nil
}

// dependencyRows maps the inventory section's report rows to Dependency
// records for repoID, folding the type/dependency_type alias and normalising
// the phase.
func dependencyRows(repoID uint, in []dependencyReportRow) []db.Dependency {
	rows := make([]db.Dependency, 0, len(in))
	for _, d := range in {
		depType := d.Type
		if depType == "" {
			depType = d.DependencyType
		}
		rows = append(rows, db.Dependency{
			RepositoryID:          repoID,
			Name:                  d.Name,
			Ecosystem:             db.EcosystemType(d.PURL, d.Ecosystem),
			PURL:                  d.PURL,
			Requirement:           d.Requirement,
			RequirementUnresolved: d.RequirementUnresolved,
			RequirementResolution: d.RequirementResolution,
			DependencyType:        db.NormalizeDependencyType(depType),
			ManifestPath:          d.ManifestPath,
			ManifestKind:          d.ManifestKind,
		})
	}
	return rows
}

const (
	analysisOK    = "ok"
	analysisError = "error"
)

type dependencyEnvelope struct {
	SchemaVersion  int    `json:"schema_version"`
	Commit         string `json:"commit"`
	GeneratedAt    string `json:"generated_at"`
	GitPkgsVersion string `json:"git_pkgs_version"`
	Analyses       struct {
		Inventory struct {
			analysisSection
			Result []dependencyReportRow `json:"result"`
		} `json:"inventory"`
		SBOM struct {
			analysisSection
			Result json.RawMessage `json:"result"`
		} `json:"sbom"`
	} `json:"analyses"`
}

type analysisSection struct {
	Status   string   `json:"status"`
	Error    string   `json:"error"`
	Warnings []string `json:"warnings"`
}

// buildGeneratedSBOM parses the envelope's sbom section into an SBOMUpload
// snapshot for the scan's repository. A missing or empty section returns
// (nil, nil); a section that reported an error, or a document that fails to
// parse, returns that error for the caller to log. Either way the caller
// writes inventory rows without a snapshot.
func buildGeneratedSBOM(scan *db.Scan, env dependencyEnvelope) (*db.SBOMUpload, error) {
	sec := env.Analyses.SBOM
	if sec.Status != analysisOK {
		if sec.Error != "" {
			return nil, errors.New(sec.Error)
		}
		return nil, nil
	}
	if len(sec.Result) == 0 || string(sec.Result) == "{}" || string(sec.Result) == "null" {
		return nil, nil
	}
	doc, err := sbom.Parse(sec.Result)
	if err != nil {
		return nil, fmt.Errorf("parse cyclonedx: %w", err)
	}
	commit := env.Commit
	if commit == "" {
		commit = scan.Commit
	}
	up := db.SBOMUpload{
		Name:         doc.Document.Name,
		Format:       string(doc.Type),
		SpecVersion:  doc.SpecVersion,
		Origin:       db.SBOMOriginGenerated,
		RepositoryID: &scan.RepositoryID,
		ScanID:       &scan.ID,
		Commit:       commit,
		Current:      true,
		PackageCount: len(doc.Packages),
	}
	scope := doc.ClassifyScope()
	for _, p := range doc.Packages {
		purl := p.PURL()
		lic := p.LicenseDeclared
		if lic == "" {
			lic = p.LicenseConcluded
		}
		up.Packages = append(up.Packages, db.SBOMPackage{
			Name:      p.Name,
			Version:   p.Version,
			PURL:      purl,
			Ecosystem: db.EcosystemType(purl, ""),
			License:   lic,
			Scope:     scope[p.ID],
		})
	}
	return &up, nil
}

func shortCommit(s string) string {
	const n = 12
	if len(s) > n {
		return s[:n]
	}
	return s
}

type dependencyReportRow struct {
	Name                  string `json:"name"`
	Ecosystem             string `json:"ecosystem"`
	PURL                  string `json:"purl"`
	Requirement           string `json:"requirement"`
	RequirementUnresolved bool   `json:"requirement_unresolved"`
	RequirementResolution string `json:"requirement_resolution"`
	Type                  string `json:"type"`
	DependencyType        string `json:"dependency_type"`
	ManifestPath          string `json:"manifest_path"`
	ManifestKind          string `json:"manifest_kind"`
}

func (w *Worker) resolveMavenDependencyRequirements(scan *db.Scan, deps []dependencyReportRow, emit func(Event)) {
	srcRoot := filepath.Join(w.scanWorkRoot(scan), "src")
	resolved := map[string]map[string]mavenpom.ResolvedDep{}
	for i := range deps {
		if !isMavenPOMDependency(deps[i]) {
			continue
		}
		pomPath, ok := containedPOMPath(srcRoot, deps[i].ManifestPath)
		if !ok {
			markRequirementUnresolved(&deps[i], string(mavenpom.UnresolvedParent))
			continue
		}
		byGA, ok := resolved[pomPath]
		if !ok {
			byGA = resolveLocalPOMDependencies(pomPath, srcRoot, emit)
			resolved[pomPath] = byGA
		}
		if byGA == nil {
			markRequirementUnresolved(&deps[i], string(mavenpom.UnresolvedParent))
			continue
		}
		rd, ok := byGA[deps[i].Name]
		if !ok {
			markRequirementUnresolved(&deps[i], fallbackRequirementResolution(deps[i].Requirement))
			continue
		}
		if rd.Version != "" {
			deps[i].Requirement = rd.Version
		} else if rd.Expression != "" {
			deps[i].Requirement = rd.Expression
		}
		deps[i].RequirementResolution = string(rd.Resolution)
		deps[i].RequirementUnresolved = rd.Resolution != mavenpom.Resolved
	}
}

func isMavenPOMDependency(dep dependencyReportRow) bool {
	if dep.ManifestPath == "" || filepath.Base(dep.ManifestPath) != "pom.xml" {
		return false
	}
	if strings.HasPrefix(dep.PURL, "pkg:maven/") {
		return true
	}
	return strings.EqualFold(dep.Ecosystem, "maven")
}

func resolveLocalPOMDependencies(pomPath, srcRoot string, emit func(Event)) map[string]mavenpom.ResolvedDep {
	if !localPOMParentsStayUnderRoot(pomPath, srcRoot) {
		return nil
	}
	ep, err := mavenpom.ResolveLocal(context.Background(), pomPath, srcRoot, mavenpom.Options{})
	if err != nil {
		emit(Event{Kind: KindText, Text: "maven pom resolver skipped " + pomPath + ": " + err.Error()})
		return nil
	}
	deps := make(map[string]mavenpom.ResolvedDep, len(ep.Dependencies))
	for _, dep := range ep.Dependencies {
		deps[dep.GroupID+":"+dep.ArtifactID] = dep
	}
	return deps
}

func markRequirementUnresolved(dep *dependencyReportRow, resolution string) {
	dep.RequirementUnresolved = true
	if dep.RequirementResolution == "" {
		dep.RequirementResolution = resolution
	}
}

func fallbackRequirementResolution(requirement string) string {
	if strings.Contains(requirement, "${env.") {
		return string(mavenpom.UnresolvedEnv)
	}
	if strings.Contains(requirement, "${") {
		return string(mavenpom.UnresolvedProperty)
	}
	return string(mavenpom.UnresolvedMissing)
}

func containedPOMPath(srcRoot, manifestPath string) (string, bool) {
	if manifestPath == "" || filepath.IsAbs(manifestPath) || !filepath.IsLocal(manifestPath) {
		return "", false
	}
	if filepath.Base(manifestPath) != "pom.xml" {
		return "", false
	}
	srcRootAbs, err := filepath.Abs(srcRoot)
	if err != nil {
		return "", false
	}
	pomPath := filepath.Join(srcRootAbs, filepath.Clean(manifestPath))
	if !pathUnderRoot(pomPath, srcRootAbs) || !realPathUnderRoot(pomPath, srcRootAbs) {
		return "", false
	}
	return pomPath, true
}

const maxLocalPOMParentDepth = 32

func localPOMParentsStayUnderRoot(rootPath, srcRoot string) bool {
	seen := map[string]bool{}
	path := rootPath
	for range maxLocalPOMParentDepth {
		if seen[path] || !realPathUnderRoot(path, srcRoot) {
			return false
		}
		seen[path] = true
		info, err := os.Lstat(path)
		if err != nil {
			return true
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return true
		}
		p, err := mavenpom.ParsePOM(data)
		if err != nil || p.Parent == nil {
			return true
		}
		rel := p.Parent.LocalPath()
		if rel == "" {
			return true
		}
		if filepath.IsAbs(rel) {
			return false
		}
		next := filepath.Clean(filepath.Join(filepath.Dir(path), rel))
		if info, err := os.Lstat(next); err == nil && info.IsDir() {
			next = filepath.Join(next, "pom.xml")
		}
		if !pathUnderRoot(next, srcRoot) || !realPathUnderRoot(next, srcRoot) {
			return false
		}
		path = next
	}
	return false
}

func pathUnderRoot(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func realPathUnderRoot(path, root string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	realPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		realPath, err = filepath.Abs(path)
		if err != nil {
			return false
		}
	}
	return pathUnderRoot(realPath, realRoot)
}

// parseSubprojectsOutput replaces Subproject rows for the scan's
// repository. Subprojects are a projection of the repo layout produced
// by the subprojects skill; a fresh run reflects the current clone and
// replaces any prior set.
func (w *Worker) parseSubprojectsOutput(ctx context.Context, scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Subprojects []struct {
			Path        string `json:"path"`
			Name        string `json:"name"`
			Kind        string `json:"kind"`
			Description string `json:"description"`
		} `json:"subprojects"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse subprojects: %w", err)
	}
	rows := make([]db.Subproject, 0, len(result.Subprojects))
	for _, sp := range result.Subprojects {
		path := strings.Trim(sp.Path, "/ \t\n")
		if path == "" {
			continue
		}
		rows = append(rows, db.Subproject{
			RepositoryID: scan.RepositoryID,
			Path:         path,
			Name:         sp.Name,
			Kind:         sp.Kind,
			Description:  sp.Description,
		})
	}
	// Upsert keyed on (repository_id, path) so a surviving subproject keeps
	// its id across re-runs — Package/Advisory.SubprojectID reference it, and
	// a re-pointed link is cheaper to keep than to rebuild. Rows for paths the
	// skill no longer reports are pruned; a later attribution reconcile moves
	// any package/advisory that pointed at a pruned row back to repo-level.
	// The whole set is rewritten in one transaction so a mid-way failure can't
	// leave a half-updated projection.
	if err := w.ingestTransaction(ctx, scan, "ingest_subprojects", func(tx *gorm.DB) error {
		keep := make([]string, 0, len(rows))
		for i := range rows {
			row := rows[i]
			keep = append(keep, row.Path)
			var existing db.Subproject
			err := tx.Where("repository_id = ? AND path = ?", row.RepositoryID, row.Path).First(&existing).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				if err := tx.Create(&row).Error; err != nil {
					return fmt.Errorf("create subproject: %w", err)
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("load subproject: %w", err)
			}
			// Update the skill-owned fields only; leave DisclosureChannel,
			// which the attribution reconcile / maintainers skill owns.
			existing.Name = row.Name
			existing.Kind = row.Kind
			existing.Description = row.Description
			if err := tx.Save(&existing).Error; err != nil {
				return fmt.Errorf("update subproject: %w", err)
			}
		}
		// Only a whole-repository run may prune. A sub-path-scoped run saw at
		// most a fragment of the tree (a slipped hard scope, or a soft run the
		// agent nonetheless narrowed), so its enumeration is not authoritative
		// for the repo; pruning against it would delete every sibling's row.
		// scanScopeHard already keeps subprojects whole-tree, so a scoped run
		// reaching here means it was mis-scoped some other way — this backstop
		// turns that into a harmless upsert-only pass instead of a table wipe.
		if scan.SubPath == "" {
			prune := tx.Where("repository_id = ?", scan.RepositoryID)
			if len(keep) > 0 {
				prune = prune.Where("path NOT IN ?", keep)
			}
			if err := prune.Delete(&db.Subproject{}).Error; err != nil {
				return fmt.Errorf("prune subprojects: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("saved %d subproject(s)", len(rows))})
	w.reconcileSubprojectLinksIfEnabled(scan.RepositoryID)
	return nil
}

// parseRepoOverviewOutput reads `brief`'s structured output and writes
// the detected fields onto the Repository row. Brief wins over
// ecosyste.ms for the fields it produces (languages, default branch,
// license) — the detection is typically more accurate than the upstream
// API for self-hosted or sparsely-populated repos. Fields brief leaves
// empty are left alone, so ecosyste.ms still fills gaps.
func (w *Worker) parseRepoOverviewOutput(scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Git struct {
			DefaultBranch string `json:"default_branch"`
		} `json:"git"`
		Languages []struct {
			Name     string `json:"name"`
			Category string `json:"category"`
		} `json:"languages"`
		Resources struct {
			LicenseType string `json:"license_type"`
		} `json:"resources"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		emit(Event{Kind: KindText, Text: "repo-overview: skipping backfill, unparseable JSON"})
		return nil
	}
	updates := map[string]any{}
	var names []string
	for _, l := range result.Languages {
		if l.Category != "" && l.Category != "language" {
			continue
		}
		if l.Name != "" {
			names = append(names, l.Name)
		}
	}
	if len(names) > 0 {
		updates["languages"] = strings.Join(names, ", ")
	}
	if result.Git.DefaultBranch != "" {
		updates["default_branch"] = result.Git.DefaultBranch
	}
	if result.Resources.LicenseType != "" {
		updates["license"] = result.Resources.LicenseType
	}
	if len(updates) == 0 {
		return nil
	}
	if err := w.DB.Model(&db.Repository{}).Where("id = ?", scan.RepositoryID).Updates(updates).Error; err != nil {
		return fmt.Errorf("update repo: %w", err)
	}
	keys := make([]string, 0, len(updates))
	for k := range updates {
		keys = append(keys, k)
	}
	emit(Event{Kind: KindText, Text: "repo-overview: wrote " + strings.Join(keys, ", ")})
	return nil
}

// parsePostureOutput writes the disclosure-readiness tier and summary onto
// the Repository row. The full check list stays in scan.Report; only the
// tier and one-line summary are promoted to columns so the repo list can
// sort and filter on them.
func (w *Worker) parsePostureOutput(scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Tier    string `json:"tier"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse posture: %w", err)
	}
	tier := strings.TrimSpace(result.Tier)
	switch tier {
	case "ready", "partial", "unprepared":
	case "":
		emit(Event{Kind: KindText, Text: "posture: no tier in report, leaving repository unchanged"})
		return nil
	default:
		return fmt.Errorf("posture tier %q is not one of ready|partial|unprepared", tier)
	}
	updates := map[string]any{
		"posture":         tier,
		"posture_summary": strings.TrimSpace(result.Summary),
	}
	if err := w.DB.Model(&db.Repository{}).Where("id = ?", scan.RepositoryID).Updates(updates).Error; err != nil {
		return fmt.Errorf("update posture: %w", err)
	}
	emit(Event{Kind: KindText, Text: "posture: " + tier})
	return nil
}

// parseComplianceOutput replaces the repository's ComplianceControl rows with
// the report's control verdicts and derives Repository.BaselineLevel from
// them: the highest level whose applicable controls all passed, with every
// lower level also passed. Anything other than PASS counts against a level
// and NA controls are left out of it, darnit's per-level rule, chained here
// so a level only counts once every lower level is attained.
func (w *Worker) parseComplianceOutput(ctx context.Context, scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Controls []struct {
			ID      string `json:"id"`
			Level   int    `json:"level"`
			Status  string `json:"status"`
			Details string `json:"details"`
			Source  string `json:"source"`
		} `json:"controls"`
		Total int    `json:"total"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse compliance: %w", err)
	}
	if result.Total != len(result.Controls) {
		return fmt.Errorf("compliance report carries %d controls but total says %d", len(result.Controls), result.Total)
	}
	if scan.SubPath != "" {
		emit(Event{Kind: KindText, Text: "subpath scan: repo-level compliance rows unchanged"})
		return nil
	}
	if len(result.Controls) == 0 {
		reason := result.Error
		if reason == "" {
			reason = "no controls in report"
		}
		emit(Event{Kind: KindText, Text: "compliance: " + reason + ", leaving repository unchanged"})
		return nil
	}
	rows := make([]db.ComplianceControl, 0, len(result.Controls))
	seen := make(map[string]bool, len(result.Controls))
	for _, c := range result.Controls {
		id := strings.TrimSpace(c.ID)
		switch {
		case id == "":
			return fmt.Errorf("compliance control with empty id")
		case seen[id]:
			return fmt.Errorf("compliance control %s reported twice", id)
		case c.Level < 1 || c.Level > 3:
			return fmt.Errorf("compliance control %s level %d is not 1, 2 or 3", id, c.Level)
		case !db.ComplianceStatuses[c.Status]:
			return fmt.Errorf("compliance control %s status %q is not a compliance status", id, c.Status)
		case c.Source != "darnit" && c.Source != "agent":
			return fmt.Errorf("compliance control %s source %q is not darnit or agent", id, c.Source)
		}
		seen[id] = true
		rows = append(rows, db.ComplianceControl{
			RepositoryID: scan.RepositoryID,
			ScanID:       scan.ID,
			ControlID:    id,
			Level:        c.Level,
			Status:       c.Status,
			Details:      strings.TrimSpace(c.Details),
			Source:       c.Source,
		})
	}
	level := baselineLevel(rows)
	if err := w.ingestTransaction(ctx, scan, "ingest_compliance", func(tx *gorm.DB) error {
		if err := tx.Where("repository_id = ?", scan.RepositoryID).Delete(&db.ComplianceControl{}).Error; err != nil {
			return fmt.Errorf("prune compliance controls: %w", err)
		}
		batch := slices.Clone(rows)
		if err := tx.Create(&batch).Error; err != nil {
			return fmt.Errorf("create compliance controls: %w", err)
		}
		return tx.Model(&db.Repository{}).Where("id = ?", scan.RepositoryID).Update("baseline_level", level).Error
	}); err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("compliance: %d controls, baseline level %d", len(rows), level)})
	return nil
}

func baselineLevel(rows []db.ComplianceControl) int {
	level := 0
	for lvl := 1; lvl <= 3; lvl++ {
		applicable := 0
		for _, r := range rows {
			if r.Level != lvl || r.Status == "NA" {
				continue
			}
			if r.Status != "PASS" {
				return level
			}
			applicable++
		}
		if applicable == 0 {
			return level
		}
		level = lvl
	}
	return level
}

// parseVerifyOutput records the outcome of a finding-scoped verification run.
// Each scan gets an immutable rubric row, while the human-readable summary and
// any lifecycle transition retain their existing finding audit trail entries.
func (w *Worker) parseVerifyOutput(scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("verify scan has no finding_id")
	}
	result, rubric, score, gradingError, err := decodeVerifyOutput(report)
	if err != nil {
		return err
	}
	var f db.Finding
	if err := w.DB.First(&f, *scan.FindingID).Error; err != nil {
		return fmt.Errorf("load finding %d: %w", *scan.FindingID, err)
	}
	calibration := findingSeverityCalibration{}
	if rubric != nil {
		var controls *skillContextControls
		var expectedControlIDs []string
		var unavailableReason string
		if controls = resolveFindingControls(scan.Repository.ThreatModel, f); controls != nil {
			expectedControlIDs = controls.IDs
			unavailableReason = controls.UnavailableWhy
		}
		if err := rubric.ValidateControlContext(expectedControlIDs, unavailableReason); err != nil {
			gradingError = err.Error()
			rubric = nil
			score = nil
		} else {
			calibration = calibrateFindingSeverity(controls, rubric.Criteria.ControlBypass, rubric.SeverityPrerequisites)
		}
	}
	stub := false
	if result.Status == "not_attempted" {
		if stub, err = isStubFinding(w.DB, f); err != nil {
			return err
		}
	}
	nextStatus, err := verifyNextStatus(f, scan, result, gradingError, stub)
	if err != nil {
		return err
	}
	if err := w.recordVerifyOutput(scan, f, verifyRecord{
		result:       result,
		report:       report,
		rubric:       rubric,
		score:        score,
		gradingError: gradingError,
		nextStatus:   nextStatus,
		calibration:  calibration,
	}); err != nil {
		return err
	}

	emit(Event{Kind: KindText, Text: "finding " + fmt.Sprint(f.ID) + " -> " + result.Status})
	return nil
}

// parseCriticOutput records an immutable release-viability assessment and
// updates the finding's indexed latest projection. The raw report remains the
// source of truth for preconditions, counterevidence, adjustments, and facts
// that could change the result.
func (w *Worker) parseCriticOutput(ctx context.Context, scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return errors.New("critic scan has no finding_id")
	}
	var result criticOutput
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse critic report: %w", err)
	}
	if err := validateCriticOutput(result); err != nil {
		return err
	}

	err := w.ingestTransaction(ctx, scan, "ingest_critic", func(tx *gorm.DB) error {
		var f db.Finding
		if err := tx.First(&f, *scan.FindingID).Error; err != nil {
			return fmt.Errorf("load finding %d: %w", *scan.FindingID, err)
		}
		var existing db.FindingAttackPath
		lookup := tx.Where("finding_id = ? AND scan_id = ?", f.ID, scan.ID).Limit(1).Find(&existing)
		if lookup.Error != nil {
			return fmt.Errorf("check existing critic record: %w", lookup.Error)
		}
		if lookup.RowsAffected > 0 {
			return nil
		}
		row := db.FindingAttackPath{
			FindingID:           f.ID,
			ScanID:              scan.ID,
			ProductionViability: result.ProductionViability,
			Report:              report,
		}
		if err := tx.Create(&row).Error; err != nil {
			return fmt.Errorf("record critic assessment: %w", err)
		}
		if err := tx.Model(&db.Finding{}).Where("id = ?", f.ID).
			Update("production_viability", result.ProductionViability).Error; err != nil {
			return fmt.Errorf("update production viability: %w", err)
		}
		note := fmt.Sprintf("critic: %s\nsource state: %s\nlikelihood: %s\nseverity: %s\n\n%s\n",
			result.ProductionViability, result.SourceState, result.Likelihood, f.Severity,
			strings.TrimSpace(result.Reason))
		if _, err := db.AddFindingNote(tx, f.ID, note, criticSkillName); err != nil {
			return fmt.Errorf("record critic note: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d production viability -> %s", *scan.FindingID, result.ProductionViability)})
	return nil
}

func validateCriticOutput(result criticOutput) error {
	switch result.ProductionViability {
	case db.ProductionViabilityViable, db.ProductionViabilityNonViable,
		db.ProductionViabilitySampleOrTest, db.ProductionViabilityConditionalViable:
	default:
		return fmt.Errorf("critic production_viability %q is not one of VIABLE|NON_VIABLE|SAMPLE_OR_TEST|CONDITIONAL_VIABLE", result.ProductionViability)
	}
	switch result.SourceState {
	case "PRESENT", "MOVED", "MISSING", "UNKNOWN":
	default:
		return fmt.Errorf("critic source_state %q is not one of PRESENT|MOVED|MISSING|UNKNOWN", result.SourceState)
	}
	if (result.SourceState == "MOVED" || result.SourceState == "MISSING") &&
		result.ProductionViability == db.ProductionViabilityNonViable {
		return fmt.Errorf("critic must not classify source_state %s as NON_VIABLE", result.SourceState)
	}
	switch result.Likelihood {
	case "likely", "plausible", "unlikely", "unknown":
	default:
		return fmt.Errorf("critic likelihood %q is not one of likely|plausible|unlikely|unknown", result.Likelihood)
	}
	if strings.TrimSpace(result.Reason) == "" || strings.TrimSpace(result.AttackerPosition) == "" || strings.TrimSpace(result.Impact) == "" {
		return errors.New("critic reason, attacker_position, and impact must be non-empty")
	}
	if result.AppliedAdjustments == nil {
		return errors.New("critic applied_adjustments must be present as an empty array")
	}
	if len(*result.AppliedAdjustments) != 0 {
		return errors.New("critic applied_adjustments must be empty")
	}
	return nil
}

func decodeVerifyOutput(report string) (verifyOutput, *verification.Report, *float64, string, error) {
	var result verifyOutput
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return verifyOutput{}, nil, nil, "", fmt.Errorf("parse verify report: %w", err)
	}
	if result.AttackTree == nil {
		return verifyOutput{}, nil, nil, "", errors.New("verify report requires attack_tree")
	}
	rubric, err := verification.Parse(report)
	if errors.Is(err, verification.ErrMissingRubric) {
		return verifyOutput{}, nil, nil, "", err
	}
	if err != nil {
		return result, nil, nil, err.Error(), nil
	}
	if rubric.SeverityPrerequisites == nil {
		return result, nil, nil, "verify report requires severity_prerequisites", nil
	}
	score := rubric.Score()
	return result, &rubric, &score, "", nil
}

func verifyNextStatus(f db.Finding, scan *db.Scan, result verifyOutput, gradingError string, stub bool) (db.FindingLifecycle, error) {
	if !verifyStatusValid(result.Status) {
		return "", fmt.Errorf("verify status %q is not one of confirmed|fixed|inconclusive|deferred|not_attempted", result.Status)
	}
	if gradingError != "" {
		return "", nil
	}
	switch result.Status {
	case "confirmed":
		if f.Status == db.FindingNew {
			return db.FindingEnriched, nil
		}
	case "fixed":
		// An explicit ref may be an unmerged fix branch. Only the default
		// branch proves that the finding itself has moved to fixed.
		if scan.Ref == "" {
			return db.FindingFixed, nil
		}
	case "not_attempted":
		// A stub can never be reproduced, so it is rejected instead of staying open.
		if stub {
			return db.FindingRejected, nil
		}
	case "inconclusive":
	case "deferred":
		if result.Preflight.Classification == "" || strings.TrimSpace(result.Preflight.Justification) == "" {
			return "", fmt.Errorf("verify status \"deferred\" requires preflight.classification and preflight.justification")
		}
	}
	return "", nil
}

func isStubFinding(tx *gorm.DB, f db.Finding) (bool, error) {
	if !findingOpenForVerify(f.Status) {
		return false, nil
	}
	return hasPlaceholderEvidence(tx, f)
}

// hasPlaceholderEvidence reports whether f lacks the evidence its originating skill's schema requires.
func hasPlaceholderEvidence(tx *gorm.DB, f db.Finding) (bool, error) {
	var schemas []string
	err := tx.Model(&db.Skill{}).Joins("JOIN scans ON scans.skill_name = skills.name").
		Where("scans.id = ?", f.ScanID).Limit(1).Pluck("skills.schema_json", &schemas).Error
	if err != nil {
		return false, fmt.Errorf("load originating skill of finding %d: %w", f.ID, err)
	}
	if len(schemas) == 0 || !schemaRequiresEvidence(schemas[0]) {
		return false, nil
	}
	return isStubEvidence(f.Trace, f.Boundary, f.Validation), nil
}

// writeVerifyStatus writes verify's status move, rechecking a stub rejection or a fixed move against the locked row.
func writeVerifyStatus(tx *gorm.DB, findingID uint, next db.FindingLifecycle) error {
	if next == "" {
		return nil
	}
	if next == db.FindingRejected {
		applies, err := stubRejectionStillApplies(tx, findingID)
		if err != nil || !applies {
			return err
		}
	}
	if next == db.FindingFixed {
		dismissed, err := findingDismissed(tx, findingID)
		if err != nil || dismissed {
			return err
		}
	}
	if err := db.WriteFindingField(tx, findingID, "status", string(next), db.SourceModel, "verify"); err != nil {
		return fmt.Errorf("update status: %w", err)
	}
	return nil
}

// stubRejectionStillApplies rechecks a stub rejection against the finding row under a lock.
func stubRejectionStillApplies(tx *gorm.DB, findingID uint) (bool, error) {
	var cur db.Finding
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cur, findingID).Error; err != nil {
		return false, fmt.Errorf("reload finding %d: %w", findingID, err)
	}
	return isStubFinding(tx, cur)
}

// findingDismissed reports whether the locked finding row is rejected, duplicate or not_security, whether an analyst or an automatic writer set it.
func findingDismissed(tx *gorm.DB, findingID uint) (bool, error) {
	var cur db.Finding
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("status").First(&cur, findingID).Error; err != nil {
		return false, fmt.Errorf("reload finding %d: %w", findingID, err)
	}
	switch cur.Status {
	case db.FindingRejected, db.FindingDuplicate, db.FindingNotSecurity:
		return true, nil
	default:
		return false, nil
	}
}

func findingOpenForVerify(status db.FindingLifecycle) bool {
	switch status {
	case db.FindingNew, db.FindingEnriched, db.FindingTriaged:
		return true
	default:
		return false
	}
}

func verifyStatusValid(status string) bool {
	switch status {
	case "confirmed", "fixed", "inconclusive", "deferred", "not_attempted":
		return true
	default:
		return false
	}
}

func verifyNote(
	result verifyOutput,
	rubric *verification.Report,
	score *float64,
	gradingError string,
	calibration findingSeverityCalibration,
) string {
	var b strings.Builder
	fmt.Fprintf(&b, "verify: %s\n", result.Status)
	if gradingError != "" {
		fmt.Fprintf(&b, "grading: ungraded\nrubric validation: %s\n", gradingError)
	}
	if rubric != nil && score != nil {
		fmt.Fprintf(&b, "score: %.2f\n", *score)
		if rubric.AttackTree != nil {
			fmt.Fprintf(&b, "attack tree: %s\n", rubric.AttackTree.Verdict)
			for _, blocker := range rubric.AttackTree.Blockers {
				fmt.Fprintf(&b, "attack blocker: %s\n", blocker)
			}
		}
		writeSeverityPrerequisites(&b, rubric.SeverityPrerequisites)
		for _, named := range rubric.Criteria.List() {
			fmt.Fprintf(&b, "criterion: %s = %s\n", named.Name, named.Criterion.Verdict)
		}
		gate := rubric.Criteria.ControlBypass
		if len(gate.MatchedControls) > 0 || gate.UnavailableReason != "" {
			fmt.Fprintf(&b, "control bypass: %d matched\n", len(gate.MatchedControls))
			if gate.UnavailableReason != "" {
				fmt.Fprintf(&b, "control resolution unavailable: %s\n", gate.UnavailableReason)
			}
			for _, assessment := range gate.Assessments {
				fmt.Fprintf(&b, "control: %s = %s: %s\n", assessment.ControlID, assessment.Disposition, assessment.Evidence)
			}
		}
		for _, capReason := range calibration.Caps {
			fmt.Fprintf(&b, "severity cap: %s\n", capReason)
		}
		if calibration.Incomplete {
			b.WriteString("severity calibration: incomplete\n")
		}
	}
	if result.Preflight.Classification != "" {
		fmt.Fprintf(&b, "preflight: %s\n", result.Preflight.Classification)
		if j := strings.TrimSpace(result.Preflight.Justification); j != "" {
			fmt.Fprintf(&b, "\n%s\n", j)
		}
	}
	if result.Reproducer != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimSpace(result.Reproducer))
	}
	if result.Evidence != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimSpace(result.Evidence))
	}
	if result.Notes != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimSpace(result.Notes))
	}
	return b.String()
}

func writeSeverityPrerequisites(b *strings.Builder, prerequisites *verification.SeverityPrerequisites) {
	if prerequisites == nil {
		return
	}
	for _, prerequisite := range prerequisites.List() {
		fmt.Fprintf(b, "severity prerequisite: %s = %s: %s\n", prerequisite.Name,
			prerequisite.Assessment.Value, prerequisite.Assessment.Evidence)
	}
}

type verifyRecord struct {
	result       verifyOutput
	report       string
	rubric       *verification.Report
	score        *float64
	gradingError string
	nextStatus   db.FindingLifecycle
	calibration  findingSeverityCalibration
}

func (w *Worker) recordVerifyOutput(scan *db.Scan, f db.Finding, record verifyRecord) error {
	return db.FindingWriteTransaction(w.DB, f.ID, func(tx *gorm.DB) error {
		calibration := record.calibration
		var existing db.FindingVerification
		lookup := tx.Where("finding_id = ? AND scan_id = ?", f.ID, scan.ID).Limit(1).Find(&existing)
		if lookup.Error != nil {
			return fmt.Errorf("check existing verify record: %w", lookup.Error)
		}
		if lookup.RowsAffected > 0 {
			return nil
		}
		if err := writeVerifyStatus(tx, f.ID, record.nextStatus); err != nil {
			return err
		}
		if calibration.Evaluated {
			effectiveSeverity, err := db.ReconcileFindingSeverityCap(
				tx, f.ID, calibration.Maximum, db.SourceSystem, verifySkillName,
			)
			if err != nil {
				return fmt.Errorf("reconcile severity cap: %w", err)
			}
			if !db.SeverityAtLeast(effectiveSeverity, "Low") {
				calibration.Incomplete = true
				calibration.Caps = nil
			} else if calibration.Maximum != "" && !db.SeverityAtLeast(effectiveSeverity, calibration.Maximum) {
				calibration.Caps = nil
			}
			if err := tx.Model(&db.Finding{}).Where("id = ?", f.ID).Updates(map[string]any{
				"severity_caps":                   strings.Join(calibration.Caps, "\n"),
				"severity_calibration_incomplete": calibration.Incomplete,
			}).Error; err != nil {
				return fmt.Errorf("record severity calibration: %w", err)
			}
		}
		row := db.FindingVerification{
			FindingID: f.ID,
			ScanID:    scan.ID,
			Status:    record.result.Status,
			Score:     record.score,
			Report:    record.report,
		}
		if err := tx.Create(&row).Error; err != nil {
			return fmt.Errorf("record verification: %w", err)
		}
		note := verifyNote(record.result, record.rubric, record.score, record.gradingError, calibration)
		if _, err := db.AddFindingNote(tx, f.ID, note, "verify"); err != nil {
			return fmt.Errorf("record verify note: %w", err)
		}
		return nil
	})
}

// parseBreakingChangeOutput records the breaking-change verdict on a
// finding from a static analysis of the suggested-fix diff. The verdict
// goes into Finding.BreakingChange (with the change recorded in finding
// history via WriteFindingField); the prose rationale and the
// affected_dependents list become the human-readable body in
// Finding.BreakingChangeRationale.
func (w *Worker) parseBreakingChangeOutput(scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("breaking-change scan has no finding_id")
	}
	var result struct {
		Verdict    string `json:"verdict"`
		Rationale  string `json:"rationale"`
		APIChanges []struct {
			Kind      string `json:"kind"`
			Symbol    string `json:"symbol"`
			Before    string `json:"before"`
			After     string `json:"after"`
			DiffLines string `json:"diff_lines"`
		} `json:"api_changes"`
		AffectedDependents []struct {
			Name     string `json:"name"`
			Registry string `json:"registry"`
			Reason   string `json:"reason"`
		} `json:"affected_dependents"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse breaking-change report: %w", err)
	}
	switch result.Verdict {
	case "breaking", "non_breaking", "unknown":
	default:
		return fmt.Errorf("breaking-change verdict %q is not one of breaking|non_breaking|unknown", result.Verdict)
	}

	if err := db.WriteFindingField(w.DB, *scan.FindingID, "breaking_change", result.Verdict, db.SourceModel, "breaking-change"); err != nil {
		return fmt.Errorf("update breaking_change: %w", err)
	}

	var b strings.Builder
	if reason := strings.TrimSpace(result.Rationale); reason != "" {
		b.WriteString(reason)
		b.WriteString("\n")
	}
	if len(result.AffectedDependents) > 0 {
		b.WriteString("\nAffected dependents:\n")
		for _, d := range result.AffectedDependents {
			name := d.Name
			if d.Registry != "" {
				name = d.Registry + ":" + name
			}
			if r := strings.TrimSpace(d.Reason); r != "" {
				fmt.Fprintf(&b, "- %s — %s\n", name, r)
			} else {
				fmt.Fprintf(&b, "- %s\n", name)
			}
		}
	}
	if len(result.APIChanges) > 0 {
		b.WriteString("\nAPI changes:\n")
		for _, c := range result.APIChanges {
			fmt.Fprintf(&b, "- %s %s", c.Kind, c.Symbol)
			if c.DiffLines != "" {
				fmt.Fprintf(&b, " (%s)", c.DiffLines)
			}
			b.WriteString("\n")
		}
	}
	if err := db.WriteFindingField(w.DB, *scan.FindingID, "breaking_change_rationale", strings.TrimRight(b.String(), "\n"), db.SourceModel, "breaking-change"); err != nil {
		return fmt.Errorf("update breaking_change_rationale: %w", err)
	}

	emit(Event{Kind: KindText, Text: "finding " + fmt.Sprint(*scan.FindingID) + " -> " + result.Verdict})
	return nil
}

// parseMitigationOutput stores the operational mitigation guidance and
// the optional semgrep rule the mitigate skill emits. Both go to the
// finding through WriteFindingField so analyst edits and re-runs both
// land in FindingHistory. An empty guidance body is a hard error: the
// skill is meant to produce something or write nothing at all.
func (w *Worker) parseMitigationOutput(scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("mitigate scan has no finding_id")
	}
	var result struct {
		Guidance    string `json:"guidance"`
		SemgrepRule string `json:"semgrep_rule"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse mitigation report: %w", err)
	}
	guidance := strings.TrimSpace(result.Guidance)
	if guidance == "" {
		return fmt.Errorf("mitigate report has empty guidance")
	}
	if err := db.WriteFindingField(w.DB, *scan.FindingID, "mitigation", guidance, db.SourceModel, "mitigate"); err != nil {
		return fmt.Errorf("update mitigation: %w", err)
	}
	rule := strings.TrimSpace(result.SemgrepRule)
	if err := db.WriteFindingField(w.DB, *scan.FindingID, "mitigation_semgrep", rule, db.SourceModel, "mitigate"); err != nil {
		return fmt.Errorf("update mitigation_semgrep: %w", err)
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d mitigation drafted (%d bytes, semgrep=%v)", *scan.FindingID, len(guidance), rule != "")})
	return nil
}

// minimizeRun is one side of a minimize comparison: the original
// reproduction's baseline or the reduced reproduction's confirmation runs.
type minimizeRun struct {
	FailureClass       string `json:"failure_class"`
	CrashSite          string `json:"crash_site"`
	Lines              int    `json:"lines"`
	AttemptsReproduced int    `json:"attempts_reproduced"`
}

// minimizeBug is a failure other than the original that a reduction
// triggered. It is only ever reported in the run's note.
type minimizeBug struct {
	FailureClass string `json:"failure_class"`
	CrashSite    string `json:"crash_site"`
	Evidence     string `json:"evidence"`
	Reproducer   string `json:"reproducer"`
}

type minimizeOutput struct {
	Status       string       `json:"status"`
	Original     minimizeRun  `json:"original"`
	Minimized    minimizeRun  `json:"minimized"`
	Removed      string       `json:"removed"`
	Reproducer   string       `json:"reproducer"`
	DifferentBug *minimizeBug `json:"different_bug"`
	Notes        string       `json:"notes"`
}

// minimizeStatuses are the statuses the minimize skill's schema allows.
var minimizeStatuses = map[string]bool{
	"minimized":      true,
	"not_reduced":    true,
	"not_reproduced": true,
	"deferred":       true,
	"not_attempted":  true,
}

// minimizeAttempts is how many fresh confirmation runs a reduction must pass.
const minimizeAttempts = 3

// parseMinimizeOutput re-checks the schema's rules: a report that fails repair is still parsed.
func (w *Worker) parseMinimizeOutput(scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("minimize scan has no finding_id")
	}
	var result minimizeOutput
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse minimize report: %w", err)
	}
	if !minimizeStatuses[result.Status] {
		return fmt.Errorf("minimize report has unknown status %q", result.Status)
	}
	store, err := minimizedStorable(result)
	if err != nil {
		return err
	}
	err = db.FindingWriteTransaction(w.DB, *scan.FindingID, func(tx *gorm.DB) error {
		if store {
			reproducer := strings.TrimSpace(result.Reproducer)
			if err := db.WriteFindingField(tx, *scan.FindingID, "minimized_reproducer", reproducer, db.SourceModel, minimizeSkillName); err != nil {
				return fmt.Errorf("update minimized_reproducer: %w", err)
			}
		}
		if _, err := db.AddFindingNote(tx, *scan.FindingID, minimizeNote(result, store), minimizeSkillName); err != nil {
			return fmt.Errorf("add minimize note: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d minimize: %s (stored=%v)", *scan.FindingID, result.Status, store)})
	return nil
}

// minimizedStorable is false when the reduced run hit a different failure.
func minimizedStorable(result minimizeOutput) (bool, error) {
	if result.Status != "minimized" {
		return false, nil
	}
	if strings.TrimSpace(result.Reproducer) == "" {
		return false, fmt.Errorf("minimize report has status minimized but an empty reproducer")
	}
	if got := result.Minimized.AttemptsReproduced; got != minimizeAttempts {
		return false, fmt.Errorf("minimize report has status minimized with attempts_reproduced %d, want %d", got, minimizeAttempts)
	}
	for _, v := range []string{result.Original.FailureClass, result.Original.CrashSite, result.Minimized.FailureClass, result.Minimized.CrashSite} {
		if strings.TrimSpace(v) == "" {
			return false, fmt.Errorf("minimize report has status minimized without failure_class and crash_site for both runs")
		}
	}
	return sameMinimizeFailure(result.Original, result.Minimized), nil
}

// sameMinimizeFailure compares two runs as the skill contract defines it:
// the same failure class (case-insensitive) at the same crash site.
func sameMinimizeFailure(a, b minimizeRun) bool {
	return strings.EqualFold(strings.TrimSpace(a.FailureClass), strings.TrimSpace(b.FailureClass)) &&
		strings.TrimSpace(a.CrashSite) == strings.TrimSpace(b.CrashSite)
}

// minimizeNote renders the finding note for one minimize run. stored is
// whether the reduction was written to the finding.
func minimizeNote(result minimizeOutput, stored bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "minimize: %s", result.Status)
	if result.Status == "minimized" && !stored {
		b.WriteString(", not stored (different failure)")
	}
	switch {
	case result.Original.Lines > 0 && result.Minimized.Lines > 0:
		fmt.Fprintf(&b, " (%d → %d lines)", result.Original.Lines, result.Minimized.Lines)
	case result.Original.Lines > 0:
		fmt.Fprintf(&b, " (%d lines)", result.Original.Lines)
	}
	b.WriteString("\n")
	if removed := strings.TrimSpace(result.Removed); removed != "" {
		fmt.Fprintf(&b, "\n**Removed:**\n\n%s\n", removed)
	}
	if notes := strings.TrimSpace(result.Notes); notes != "" {
		fmt.Fprintf(&b, "\n%s\n", notes)
	}
	if result.Status == "minimized" && !stored {
		writeSeparateBug(&b, minimizeBug{
			FailureClass: result.Minimized.FailureClass,
			CrashSite:    result.Minimized.CrashSite,
			Evidence: fmt.Sprintf("The original failed with `%s` at `%s`.",
				strings.TrimSpace(result.Original.FailureClass), strings.TrimSpace(result.Original.CrashSite)),
			Reproducer: result.Reproducer,
		})
	}
	if bug := result.DifferentBug; bug != nil {
		writeSeparateBug(&b, *bug)
	}
	return b.String()
}

func writeSeparateBug(b *strings.Builder, bug minimizeBug) {
	fmt.Fprintf(b, "\n### Possible separate bug\n\nA reduced input triggered `%s` at `%s` instead of the original failure. "+
		"It is not stored as the minimized reproducer. Review it and file a new finding if it is a separate issue.\n\n%s\n\n%s\n",
		strings.TrimSpace(bug.FailureClass), strings.TrimSpace(bug.CrashSite),
		strings.TrimSpace(bug.Evidence), strings.TrimSpace(bug.Reproducer))
}

// parseDiscloseOutput records the drafted GHSA summary on
// Finding.DisclosureTitle and posts a FindingNote summarising the run so
// the finding's Notes panel records that a draft was prepared, alongside
// the verify/revalidate/patch entries (#482). DisclosureTitle is distinct
// from Finding.Title: the skill's own PATCH only touches Title when it
// was empty, so a re-run against a finding with an existing title would
// otherwise lose the freshly drafted summary entirely. The disclosure
// draft body itself is on Finding.DisclosureDraft (PATCHed by the skill
// via the API); this note is the audit trail pointing at it: the GHSA
// summary, which fields were patched/preserved, the suggested
// recipients, references added, and the report's notes prose. An
// error-only report records why the skill refused to draft.
func (w *Worker) parseDiscloseOutput(scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("disclose scan has no finding_id")
	}
	var result struct {
		GHSA struct {
			Summary string `json:"summary"`
		} `json:"ghsa"`
		Patched             []string `json:"patched"`
		Preserved           []string `json:"preserved"`
		SuggestedRecipients string   `json:"suggested_recipients"`
		ReferencesAdded     int      `json:"references_added"`
		ReferencesSkipped   int      `json:"references_skipped"`
		Notes               string   `json:"notes"`
		Error               string   `json:"error"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse disclose report: %w", err)
	}

	var b strings.Builder
	if result.Error != "" {
		fmt.Fprintf(&b, "disclose: refused\n\n%s\n", strings.TrimSpace(result.Error))
	} else {
		if summary := strings.TrimSpace(result.GHSA.Summary); summary != "" {
			if err := db.WriteFindingField(w.DB, *scan.FindingID, "disclosure_title", summary, db.SourceModel, "disclose"); err != nil {
				return fmt.Errorf("update disclosure_title: %w", err)
			}
		}
		b.WriteString("disclose: drafted")
		if result.GHSA.Summary != "" {
			fmt.Fprintf(&b, " %q", result.GHSA.Summary)
		}
		b.WriteString("\n\n")
		if len(result.Patched) > 0 {
			fmt.Fprintf(&b, "Patched: %s\n", strings.Join(result.Patched, ", "))
		}
		if len(result.Preserved) > 0 {
			fmt.Fprintf(&b, "Preserved: %s\n", strings.Join(result.Preserved, ", "))
		}
		if r := strings.TrimSpace(result.SuggestedRecipients); r != "" {
			fmt.Fprintf(&b, "Suggested recipients: %s\n", r)
		}
		if result.ReferencesAdded > 0 || result.ReferencesSkipped > 0 {
			fmt.Fprintf(&b, "References: %d added, %d skipped\n",
				result.ReferencesAdded, result.ReferencesSkipped)
		}
		if result.Notes != "" {
			fmt.Fprintf(&b, "\n%s\n", strings.TrimSpace(result.Notes))
		}
	}
	if _, err := db.AddFindingNote(w.DB, *scan.FindingID, b.String(), "disclose"); err != nil {
		return fmt.Errorf("record disclose note: %w", err)
	}

	emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d disclosure draft note posted", *scan.FindingID)})
	return nil
}

// parseReleaseWatchOutput records whether the upstream has cut a
// release containing the fix. When released=true, the tag, URL, and
// timestamp go to the finding's release_tag / release_url / released_at
// columns through WriteFindingField (history recorded), and a
// FindingReference row tagged `upstream-release` makes the link visible
// in the references panel. A released=false run is also fine: it just
// records a short note and waits for the next run to check again.
func (w *Worker) parseReleaseWatchOutput(scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("release-watch scan has no finding_id")
	}
	var result struct {
		Released   bool   `json:"released"`
		ReleaseTag string `json:"release_tag"`
		ReleaseURL string `json:"release_url"`
		ReleaseAt  string `json:"release_at"`
		Notes      string `json:"notes"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse release-watch report: %w", err)
	}
	// Validate the report shape before touching the DB so a malformed
	// run fails fast and the rejection paths can be tested without a
	// backing database.
	var releaseAt time.Time
	if result.Released {
		if strings.TrimSpace(result.ReleaseTag) == "" || strings.TrimSpace(result.ReleaseURL) == "" {
			return fmt.Errorf("release-watch report claims released=true but is missing release_tag or release_url")
		}
		parsed, err := time.Parse(time.RFC3339, result.ReleaseAt)
		if err != nil {
			return fmt.Errorf("parse release_at %q: %w", result.ReleaseAt, err)
		}
		releaseAt = parsed
	}
	var f db.Finding
	if err := w.DB.First(&f, *scan.FindingID).Error; err != nil {
		return fmt.Errorf("load finding %d: %w", *scan.FindingID, err)
	}

	if !result.Released {
		// Negative observations get a note row so the operator can see
		// what the latest run said without trawling scan logs.
		if reason := strings.TrimSpace(result.Notes); reason != "" {
			if _, err := db.AddFindingNote(w.DB, f.ID, "release-watch: not released\n\n"+reason, "release-watch"); err != nil {
				return fmt.Errorf("record release-watch note: %w", err)
			}
		}
		emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d: no release yet", f.ID)})
		return nil
	}

	if err := db.WriteFindingField(w.DB, f.ID, "release_tag", result.ReleaseTag, db.SourceModel, "release-watch"); err != nil {
		return fmt.Errorf("update release_tag: %w", err)
	}
	if err := db.WriteFindingField(w.DB, f.ID, "release_url", result.ReleaseURL, db.SourceModel, "release-watch"); err != nil {
		return fmt.Errorf("update release_url: %w", err)
	}
	if err := db.WriteFindingTimeField(w.DB, f.ID, "released_at", releaseAt, db.SourceModel, "release-watch"); err != nil {
		return fmt.Errorf("update released_at: %w", err)
	}

	// Dedupe the references row so re-runs that re-confirm the same
	// release (the skill's idempotency contract) do not pile up identical
	// rows in the references panel. Match on (finding, tag, URL); a
	// different URL for the same finding would still be a separate row.
	var existingRef int64
	if err := w.DB.Model(&db.FindingReference{}).
		Where("finding_id = ? AND tags = ? AND url = ?", f.ID, "upstream-release", result.ReleaseURL).
		Count(&existingRef).Error; err != nil {
		return fmt.Errorf("check existing release reference: %w", err)
	}
	if existingRef == 0 {
		if _, err := db.AddFindingReference(w.DB, f.ID, result.ReleaseURL, "upstream-release",
			"Upstream release "+result.ReleaseTag+" containing the fix"); err != nil {
			return fmt.Errorf("record release reference: %w", err)
		}
	}

	emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d released as %s (%s)", f.ID, result.ReleaseTag, releaseAt.UTC().Format(time.RFC3339))})
	return nil
}

// parseRevalidateOutput records the cheap classifier verdict for a
// finding. The verdict and reason become a FindingNote; an adjusted
// severity overwrites the finding's severity (with the change recorded
// in finding history via WriteFindingField); true_positive promotes
// new -> enriched, and already_fixed closes active findings as fixed.
// Rejection of false positives stays a human act, so false_positive
// does not transition status.
func (w *Worker) parseRevalidateOutput(scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("revalidate scan has no finding_id")
	}
	var result struct {
		Verdict                string `json:"verdict"`
		Reason                 string `json:"reason"`
		PrivilegeRequired      string `json:"privilege_required"`
		AdjustedSeverity       string `json:"adjusted_severity"`
		AdjustedSeverityReason string `json:"adjusted_severity_reason"`
		AnalystFeedbackIDs     []uint `json:"analyst_feedback_ids"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse revalidate report: %w", err)
	}
	switch result.Verdict {
	case "true_positive", "false_positive", "already_fixed", "uncertain":
	default:
		return fmt.Errorf("revalidate verdict %q is not one of true_positive|false_positive|already_fixed|uncertain", result.Verdict)
	}
	switch result.PrivilegeRequired {
	case "", "none", "authenticated", "admin", "maintainer", "local-root":
	default:
		return fmt.Errorf("revalidate privilege_required %q is not one of none|authenticated|admin|maintainer|local-root", result.PrivilegeRequired)
	}
	var f db.Finding
	if err := w.DB.First(&f, *scan.FindingID).Error; err != nil {
		return fmt.Errorf("load finding %d: %w", *scan.FindingID, err)
	}

	// Skip findings that have left the active funnel. A concurrent
	// finding-dedup pass (or an analyst) may have closed this finding
	// between enqueue and run; revalidating it would promote new->enriched,
	// cache a verdict, and chain a verify run on a finding nobody will look
	// at — wasted spend, and the promotion would clobber a just-applied
	// duplicate status back to enriched.
	if f.Status.Closed() {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d is %s; skipping revalidate", f.ID, f.Status)})
		return nil
	}

	// Cache the verdict on the finding so the audit queue can filter
	// without scanning finding_notes (#362). Written before the status
	// transition so a true_positive promotion sits on top of the verdict
	// row in finding history.
	if err := db.WriteFindingField(w.DB, f.ID, "last_revalidate_verdict", result.Verdict, db.SourceModel, "revalidate"); err != nil {
		return fmt.Errorf("update last_revalidate_verdict: %w", err)
	}
	if novelty, ok := revalidateNovelty(f.Novelty, result.Verdict); ok {
		if err := w.DB.Model(&db.Finding{}).Where("id = ?", f.ID).
			Update("novelty", novelty).Error; err != nil {
			return fmt.Errorf("update novelty: %w", err)
		}
	}

	// Status transitions: true_positive promotes new -> enriched;
	// already_fixed auto-closes active findings because the cheap git-history
	// check found an upstream change that addressed the trace (#112).
	// false_positive does not auto-reject; the analyst owns rejection.
	switch {
	case result.Verdict == "true_positive" && f.Status == db.FindingNew:
		if err := db.WriteFindingField(w.DB, f.ID, "status", string(db.FindingEnriched), db.SourceModel, "revalidate"); err != nil {
			return fmt.Errorf("update status: %w", err)
		}
	case result.Verdict == "already_fixed":
		if err := db.WriteFindingField(w.DB, f.ID, "status", string(db.FindingFixed), db.SourceModel, "revalidate"); err != nil {
			return fmt.Errorf("update status: %w", err)
		}
	}

	// Severity adjustment, with history. WriteFindingField is a no-op
	// when the value is unchanged, so an "adjusted" severity that
	// matches the original leaves the audit trail clean.
	if result.AdjustedSeverity != "" {
		switch result.AdjustedSeverity {
		case "Critical", "High", "Medium", "Low":
		default:
			return fmt.Errorf("revalidate adjusted_severity %q is not one of Critical|High|Medium|Low", result.AdjustedSeverity)
		}
		if err := db.WriteFindingField(w.DB, f.ID, "severity", result.AdjustedSeverity, db.SourceModel, "revalidate"); err != nil {
			return fmt.Errorf("update severity: %w", err)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "revalidate: %s\n", result.Verdict)
	if result.PrivilegeRequired != "" {
		fmt.Fprintf(&b, "privilege: %s\n", result.PrivilegeRequired)
	}
	if reason := strings.TrimSpace(result.Reason); reason != "" {
		fmt.Fprintf(&b, "\n%s\n", reason)
	}
	if result.AdjustedSeverity != "" {
		fmt.Fprintf(&b, "\nseverity %s -> %s", f.Severity, result.AdjustedSeverity)
		if r := strings.TrimSpace(result.AdjustedSeverityReason); r != "" {
			fmt.Fprintf(&b, ": %s", r)
		}
		b.WriteString("\n")
	}
	if _, err := db.AddFindingNote(w.DB, f.ID, b.String(), "revalidate"); err != nil {
		return fmt.Errorf("record revalidate note: %w", err)
	}

	emit(Event{Kind: KindText, Text: "finding " + fmt.Sprint(f.ID) + " -> " + result.Verdict})
	if result.Verdict == "false_positive" {
		w.recordFeedbackConfirmations(scan, &f, result.AnalystFeedbackIDs, emit)
	}

	// Hand the verdict to the web layer for downstream chaining. The
	// post-adjustment severity is what the chain reads: when revalidate
	// downgrades a High to Medium, the chain to verify must respect that,
	// not the original claim.
	finalSeverity := f.Severity
	if result.AdjustedSeverity != "" {
		finalSeverity = result.AdjustedSeverity
	}
	if w.OnRevalidateVerdict != nil {
		w.OnRevalidateVerdict(scan, &f, result.Verdict, finalSeverity)
	}
	return nil
}

func revalidateNovelty(current db.FindingNovelty, verdict string) (db.FindingNovelty, bool) {
	// A failed deterministic check remains not_checked. The model is told to
	// return uncertain in this case; it cannot manufacture missing history.
	if current == "" || current == db.FindingNoveltyNotChecked {
		return "", false
	}
	switch verdict {
	case "true_positive":
		return db.FindingNoveltyUnfixed, current != db.FindingNoveltyUnfixed
	case "already_fixed":
		return db.FindingNoveltyFixed, current != db.FindingNoveltyFixed
	default:
		return "", false
	}
}

// dedupGroup is one head-plus-members relation from a finding-dedup report.
// Duplicates and subsumed both fit this shape (canonical/parent + children);
// chains have no head, so HeadID is 0 there and applyDedupChains reads
// MemberIDs only.
type dedupGroup struct {
	HeadID    uint
	MemberIDs []uint
	Reason    string
	// BetterID is the member whose evidence should replace the head's
	// report body. Duplicates only; 0 means keep the head as is.
	BetterID uint
}

func (w *Worker) parseFindingDedupOutput(scan *db.Scan, report string, emit func(Event)) error {
	var result struct {
		Duplicates []struct {
			CanonicalID      uint   `json:"canonical_id"`
			DuplicateIDs     []uint `json:"duplicate_ids"`
			BetterEvidenceID uint   `json:"better_evidence_id"`
			Reason           string `json:"reason"`
		} `json:"duplicates"`
		Subsumed []struct {
			ParentID    uint   `json:"parent_id"`
			SubsumedIDs []uint `json:"subsumed_ids"`
			Reason      string `json:"reason"`
		} `json:"subsumed"`
		Chains []struct {
			FindingIDs []uint `json:"finding_ids"`
			Reason     string `json:"reason"`
		} `json:"chains"`
	}
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse finding_dedup report: %w", err)
	}
	if len(result.Duplicates)+len(result.Subsumed)+len(result.Chains) == 0 {
		emit(Event{Kind: KindText, Text: "finding-dedup: no relations reported"})
		return nil
	}
	if len(result.Duplicates)+len(result.Subsumed)+len(result.Chains) > maxDedupReportGroups {
		return &SchemaValidationError{Skill: findingDedupSkill, Detail: fmt.Sprintf("report exceeds %d relation groups", maxDedupReportGroups)}
	}
	inputIDs, longReason := 0, false
	for _, g := range result.Duplicates {
		inputIDs += 1 + len(g.DuplicateIDs)
		longReason = longReason || dedupReasonTooLong(g.Reason)
	}
	for _, g := range result.Subsumed {
		inputIDs += 1 + len(g.SubsumedIDs)
		longReason = longReason || dedupReasonTooLong(g.Reason)
	}
	for _, g := range result.Chains {
		inputIDs += len(g.FindingIDs)
		longReason = longReason || dedupReasonTooLong(g.Reason)
	}
	if inputIDs > maxDedupReportIDs {
		return &SchemaValidationError{Skill: findingDedupSkill, Detail: fmt.Sprintf("report exceeds %d ID references", maxDedupReportIDs)}
	}
	if longReason {
		return &SchemaValidationError{Skill: findingDedupSkill, Detail: fmt.Sprintf("report exceeds %d characters in a reason", maxDedupReasonChars)}
	}

	skipped, promoted := 0, 0
	marked, err := w.applyDedupHeaded(scan.RepositoryID, dedupHeaderDuplicate, true,
		mapDedupGroups(result.Duplicates, func(g struct {
			CanonicalID      uint   `json:"canonical_id"`
			DuplicateIDs     []uint `json:"duplicate_ids"`
			BetterEvidenceID uint   `json:"better_evidence_id"`
			Reason           string `json:"reason"`
		}) dedupGroup {
			return dedupGroup{HeadID: g.CanonicalID, MemberIDs: g.DuplicateIDs, Reason: g.Reason, BetterID: g.BetterEvidenceID}
		}), &skipped, &promoted)
	if err != nil {
		return err
	}

	// Subsumed findings do not change status: the bug is real and stays in
	// the database, but the API resolves the note marker into subsumed_by
	// (db.SubsumingParent) and disclose and report-upstream refuse to file
	// it separately (the parent is what the maintainer should see). Same
	// repo-and-open guards as duplicates apply.
	subsumed, err := w.applyDedupHeaded(scan.RepositoryID, dedupHeaderSubsumed, false,
		mapDedupGroups(result.Subsumed, func(g struct {
			ParentID    uint   `json:"parent_id"`
			SubsumedIDs []uint `json:"subsumed_ids"`
			Reason      string `json:"reason"`
		}) dedupGroup {
			return dedupGroup{HeadID: g.ParentID, MemberIDs: g.SubsumedIDs, Reason: g.Reason}
		}), &skipped, nil)
	if err != nil {
		return err
	}

	chained, err := w.applyDedupChains(scan.RepositoryID,
		mapDedupGroups(result.Chains, func(g struct {
			FindingIDs []uint `json:"finding_ids"`
			Reason     string `json:"reason"`
		}) dedupGroup {
			return dedupGroup{MemberIDs: g.FindingIDs, Reason: g.Reason}
		}), &skipped)
	if err != nil {
		return err
	}

	emit(Event{Kind: KindText, Text: fmt.Sprintf(
		"finding-dedup: marked %d duplicate(s), took better evidence for %d, noted %d subsumed, noted %d chain member(s), skipped %d",
		marked, promoted, subsumed, chained, skipped)})
	return nil
}

func mapDedupGroups[T any](in []T, f func(T) dedupGroup) []dedupGroup {
	out := make([]dedupGroup, len(in))
	for i, g := range in {
		out[i] = f(g)
	}
	return out
}

// applyDedupHeaded handles the duplicate and subsumed shapes: one head
// (canonical or parent) plus a list of members that each get a note
// pointing at the head. When flipStatus is set the member's lifecycle
// moves to duplicate; otherwise (subsumed) only the note lands. A
// duplicate named by BetterID also lends its evidence to the head, counted
// in promoted when that is non-nil.
func (w *Worker) applyDedupHeaded(repoID uint, verb string, flipStatus bool, groups []dedupGroup, skipped, promoted *int) (int, error) {
	n := 0
	for _, g := range groups {
		applied, err := w.applyDedupHeadedGroup(repoID, verb, flipStatus, g, skipped, promoted)
		n += applied
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func (w *Worker) applyDedupHeadedGroup(repoID uint, verb string, flipStatus bool, g dedupGroup, skipped, promoted *int) (int, error) {
	n := 0
	ids := dedupMemberIDs(g.MemberIDs, skipped)
	if len(ids) == 0 {
		return 0, nil
	}
	head, ok := w.dedupFinding(repoID, g.HeadID)
	if !ok || !dedupCandidateOpen(head.Status) {
		*skipped += len(ids)
		return 0, nil
	}
	for _, id := range ids {
		if id == 0 || id == head.ID {
			*skipped++
			continue
		}
		member, ok := w.dedupFinding(repoID, id)
		if !ok || !dedupCandidateOpen(member.Status) {
			*skipped++
			continue
		}
		if flipStatus {
			took, err := w.markDedupDuplicate(head, member, g)
			if err != nil {
				return n, err
			}
			if took && promoted != nil {
				*promoted++
			}
		}
		if err := w.addRelationNote(member.ID, verb, []uint{head.ID}, g.Reason); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// markDedupDuplicate flips member to duplicate of head and, when it is the
// group's BetterID, moves its evidence onto head. Reports whether evidence moved.
func (w *Worker) markDedupDuplicate(head, member db.Finding, g dedupGroup) (bool, error) {
	if err := db.WriteFindingField(w.DB, member.ID, "status", string(db.FindingDuplicate), db.SourceModel, findingDedupSkill); err != nil {
		return false, fmt.Errorf("mark finding %d duplicate: %w", member.ID, err)
	}
	if err := w.DB.Model(&db.Finding{}).Where("id = ?", member.ID).Update("duplicate_of_id", head.ID).Error; err != nil {
		return false, fmt.Errorf("link finding %d to canonical %d: %w", member.ID, head.ID, err)
	}
	if member.ID != g.BetterID {
		return false, nil
	}
	return w.promoteDedupEvidence(head, member, g.Reason)
}

// minChainMembers is the smallest chain worth recording after the
// repo-and-open filter has run: a chain with one surviving member has
// nothing to compose with.
const minChainMembers = 2

// Each chain member gets a note listing every other member.
const maxChainMembers = 16

const (
	maxDedupGroupInputIDs = 256
	maxDedupReportGroups  = 256
	maxDedupReportIDs     = 4096
	// The reason is copied into every member's note.
	maxDedupReasonChars = 4096
)

func dedupReasonTooLong(reason string) bool {
	return len(reason) > maxDedupReasonChars && utf8.RuneCountInString(reason) > maxDedupReasonChars
}

func dedupMemberIDs(ids []uint, skipped *int) []uint {
	if len(ids) > maxDedupGroupInputIDs {
		*skipped += len(ids)
		return nil
	}
	seen := make(map[uint]bool, len(ids))
	var distinct []uint
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		distinct = append(distinct, id)
	}
	return distinct
}

func (w *Worker) chainMembers(repoID uint, ids []uint, skipped *int) []uint {
	var members []uint
	for _, id := range dedupMemberIDs(ids, skipped) {
		f, ok := w.dedupFinding(repoID, id)
		if !ok || !dedupCandidateOpen(f.Status) {
			*skipped++
			continue
		}
		members = append(members, f.ID)
	}
	return members
}

// applyDedupChains handles the chain shape: every member stays open and
// each gets a note listing the OTHER members so disclose on any one of
// them can fetch exactly the ids it needs to compose.
func (w *Worker) applyDedupChains(repoID uint, groups []dedupGroup, skipped *int) (int, error) {
	n := 0
	for _, g := range groups {
		members := w.chainMembers(repoID, g.MemberIDs, skipped)
		if len(members) < minChainMembers {
			continue
		}
		if len(members) > maxChainMembers {
			*skipped += len(members)
			continue
		}
		for _, m := range members {
			others := make([]uint, 0, len(members)-1)
			for _, o := range members {
				if o != m {
					others = append(others, o)
				}
			}
			if err := w.addRelationNote(m, dedupHeaderChains, others, g.Reason); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

func (w *Worker) dedupFinding(repoID, findingID uint) (db.Finding, bool) {
	if findingID == 0 {
		return db.Finding{}, false
	}
	var f db.Finding
	if err := w.DB.First(&f, findingID).Error; err != nil {
		return db.Finding{}, false
	}
	if f.RepositoryID != repoID {
		return db.Finding{}, false
	}
	return f, true
}

// dedupCandidateOpen reports whether a finding is still in the active funnel
// and so eligible to be marked (or kept as) a duplicate. The complement of
// db.FindingLifecycle.Closed.
func dedupCandidateOpen(status db.FindingLifecycle) bool {
	return !status.Closed()
}

// dedupHeader* are the fixed first-line markers written to FindingNote by
// finding-dedup, in the form "finding-dedup: <verb> finding #N[, #M...]".
// disclose matches the chains prefix in GET /findings/{id}/notes while
// db.SubsumedNotePrefix parses the subsumed one, so changing them is a
// coordinated change with those readers. The values are the human-readable
// verb, not an enum; the "#N" suffix is what the reader parses.
const (
	dedupHeaderDuplicate = "duplicates"
	dedupHeaderSubsumed  = "subsumed by"
	dedupHeaderChains    = "chains with"
	// dedupHeaderEvidence is informational only; no skill parses it.
	dedupHeaderEvidence = "took evidence from"
)

// addRelationNote records a finding-dedup relation on findingID as a note
// whose first line is a fixed marker (see dedupHeader* above) followed by
// the related ids, then a blank line and the reason. The marker line is
// what downstream skills grep for; the reason is for the analyst.
func (w *Worker) addRelationNote(findingID uint, verb string, relatedIDs []uint, reason string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "finding-dedup: %s finding ", verb)
	for i, id := range relatedIDs {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "#%d", id)
	}
	if r := strings.TrimSpace(reason); r != "" {
		fmt.Fprintf(&b, "\n\n%s", r)
	}
	if _, err := db.AddFindingNote(w.DB, findingID, b.String(), findingDedupSkill); err != nil {
		return fmt.Errorf("record %s note for finding %d: %w", verb, findingID, err)
	}
	return nil
}

// parseTime accepts RFC3339 or date-only strings. Empty input is not an
// error; the caller decides whether to omit the field.
func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// parseTimeField wraps parseTime and emits a transcript line when a non-empty
// value matches none of the accepted layouts, so a model emitting timestamps
// in an unexpected format is visible in the scan log instead of silently
// dropping the field.
func parseTimeField(emit func(Event), field, s string) (time.Time, bool) {
	t, ok := parseTime(s)
	if !ok && s != "" {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("ignoring unparseable %s value %q (want RFC3339 or YYYY-MM-DD)", field, s)})
	}
	return t, ok
}
