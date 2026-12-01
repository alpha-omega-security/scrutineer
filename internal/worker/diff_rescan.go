package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"scrutineer/internal/coverage"
	"scrutineer/internal/db"
	"scrutineer/internal/feedbackpromotion"
)

const (
	diffPatchFile          = "diff.patch"
	changedFilesFile       = "changed_files.json"
	oldThreatModelFile     = "old_threat_model.json"
	maxDiffPatchBytes      = 1 << 20
	maxDiffChangedFileRows = 200
	nameStatusMinColumns   = 2
	nameStatusRenameCols   = 3
	noDiffBaselineReason   = "no compatible baseline scan with a commit"
)

type diffStats struct {
	BaseCommit        string         `json:"base_commit"`
	HeadCommit        string         `json:"head_commit"`
	ChangedFiles      int            `json:"changed_files"`
	PatchBytes        int            `json:"patch_bytes"`
	StatusCounts      map[string]int `json:"status_counts"`
	Files             []changedFile  `json:"files,omitempty"`
	ChangedFilesFile  string         `json:"changed_files_file,omitempty"`
	DiffFile          string         `json:"diff_file,omitempty"`
	ThreatModelScanID uint           `json:"threat_model_scan_id,omitempty"`
	Limits            map[string]int `json:"limits"`
}

type changedFile struct {
	Status string `json:"status"`
	Path   string `json:"path"`
	Old    string `json:"old,omitempty"`
}

func (w *Worker) prepareDiffRescan(ctx context.Context, scan *db.Scan, workRoot string, emit func(Event)) error {
	if scan.RescanMode != db.ScanRescanModeDiff {
		return nil
	}
	if scan.Commit == "" {
		w.fallbackDiffScan(scan, "current scan has no git commit identity")
		return nil
	}

	baseline, ok := w.diffBaseline(scan)
	if !ok {
		w.fallbackDiffScan(scan, noDiffBaselineReason)
		return nil
	}
	changed, patch, reason := w.planDiff(ctx, scan, baseline, filepath.Join(workRoot, "src"))
	if reason != "" {
		w.fallbackDiffScan(scan, reason)
		return nil
	}
	scan.DiffBaseScanID = &baseline.ID
	scan.DiffBaseCommit = baseline.Commit

	if err := stageDiffFiles(workRoot, patch, changed); err != nil {
		return err
	}
	tmID, err := w.stageOldThreatModel(workRoot, scan)
	if err != nil {
		return err
	}
	scan.DiffThreatModelScanID = tmID
	scan.DiffStats = mustJSON(diffStats{
		BaseCommit:        baseline.Commit,
		HeadCommit:        scan.Commit,
		ChangedFiles:      len(changed),
		PatchBytes:        len(patch),
		StatusCounts:      countChangedStatuses(changed),
		Files:             changed,
		ChangedFilesFile:  changedFilesFile,
		DiffFile:          diffPatchFile,
		ThreatModelScanID: uintValue(tmID),
		Limits: map[string]int{
			"patch_bytes":   maxDiffPatchBytes,
			"changed_files": maxDiffChangedFileRows,
		},
	})
	// The changed-file list the worker staged itself is the only scope it
	// knows independently of the skill, so it is the only scope a
	// completeness verdict can honestly be reconciled against. No receipts
	// exist yet at staging time, so this starts partial and names why.
	setCoverage(scan, coverage.Record{
		RequestedMode: db.ScanRescanModeDiff,
		ActualMode:    db.ScanRescanModeDiff,
		Completeness:  coverage.CompletenessPartial,
		Reason:        "scan has not reported receipts for the staged changed files",
		IncludedPaths: changedPaths(changed),
	})
	if err := w.DB.Model(scan).Updates(map[string]any{
		"rescan_mode":               scan.RescanMode,
		"diff_base_scan_id":         scan.DiffBaseScanID,
		"diff_base_commit":          scan.DiffBaseCommit,
		"diff_threat_model_scan_id": scan.DiffThreatModelScanID,
		"diff_stats":                scan.DiffStats,
		"coverage":                  scan.Coverage,
		"completeness":              scan.Completeness,
	}).Error; err != nil {
		return fmt.Errorf("save diff rescan metadata: %w", err)
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("diff rescan: staged %d changed file(s), %d byte patch", len(changed), len(patch))})
	return nil
}

// DiffRescanTarget is one scan a diff rescan would run. FocusArea is the
// normalized JSON stored on the scan, and Label names it in the preview.
// Parent names the earlier target whose rescan mode this scan inherits, so
// it runs as a full scan whenever Parent does.
type DiffRescanTarget struct {
	Skill     string
	FocusArea string
	Label     string
	Parent    string
}

// DiffRescanFallbacks reports, as "label: reason" lines, why a diff rescan
// of each of targets started now would run as a full scan. A target that would
// scan the diff is left out. A remote repository's clone cache is first
// fetched to its HEAD, as the scan itself does when it starts.
func (w *Worker) DiffRescanFallbacks(ctx context.Context, repo db.Repository, subPath string, targets []DiffRescanTarget) ([]string, error) {
	var out []string
	dir, head, fetched := repo.LocalPath(), "", false
	reasons := map[string]string{}
	fullSkills := map[string]bool{}
	for _, t := range targets {
		if fullSkills[t.Parent] {
			out = append(out, t.Label+": "+t.Parent+" runs as a full scan")
			continue
		}
		scan := db.Scan{RepositoryID: repo.ID, Repository: repo, SkillName: t.Skill, FocusArea: t.FocusArea, SubPath: subPath, RescanMode: db.ScanRescanModeDiff}
		baseline, ok := w.diffBaseline(&scan)
		if !ok {
			fullSkills[t.Skill] = true
			out = append(out, t.Label+": "+noDiffBaselineReason)
			continue
		}
		if !fetched {
			fetched = true
			if repo.IsLocal() {
				head = gitHead(dir)
			} else {
				var err error
				if dir, head, err = w.refreshRepoCache(ctx, repo.URL); err != nil {
					return nil, err
				}
			}
		}
		scan.Commit = head
		reason, seen := reasons[baseline.Commit]
		if !seen {
			_, _, reason = w.planDiff(ctx, &scan, baseline, dir)
			reasons[baseline.Commit] = reason
		}
		if reason != "" {
			fullSkills[t.Skill] = true
			out = append(out, t.Label+": "+reason)
		}
	}
	return out, nil
}

// refreshRepoCache fetches the per-URL clone cache to its default branch HEAD
// and returns its src directory and that HEAD. The HEAD is read under the
// cache lock because a scan of another ref checks that ref out in the same
// src directory once the lock is released.
func (w *Worker) refreshRepoCache(ctx context.Context, url string) (dir, head string, err error) {
	cacheRoot := RepoCacheRoot(w.DataDir, url)
	if err := os.MkdirAll(cacheRoot, dirPerm); err != nil {
		return "", "", err
	}
	unlock, err := w.lockCacheContext(ctx, url)
	if err != nil {
		return "", "", err
	}
	defer unlock()
	if dir, err = ensureClone(ctx, db.Repository{URL: url}, cacheRoot, false, "", func(Event) {}); err != nil {
		return "", "", err
	}
	return dir, gitHead(dir), nil
}

// planDiff measures the diff from baseline to scan.Commit and returns the
// changed files and patch a diff rescan stages, or the reason it runs as a
// full scan instead. localDir is the checkout of a local repository; a
// remote one is diffed in its clone cache.
func (w *Worker) planDiff(ctx context.Context, scan *db.Scan, baseline db.Scan, localDir string) ([]changedFile, string, string) {
	if baseline.Commit == scan.Commit {
		return nil, "", "baseline commit equals current commit"
	}
	diffDir := localDir
	if !scan.Repository.IsLocal() {
		if err := w.EnsureCommit(ctx, scan.Repository.URL, baseline.Commit); err != nil {
			return nil, "", "baseline commit could not be fetched: " + err.Error()
		}
		diffDir = filepath.Join(RepoCacheRoot(w.DataDir, scan.Repository.URL), "src")
	}
	if !commitReachable(ctx, diffDir, baseline.Commit) {
		return nil, "", "baseline commit is unreachable"
	}
	if !commitReachable(ctx, diffDir, scan.Commit) {
		return nil, "", "current commit is unreachable"
	}

	rangeSpec := baseline.Commit + ".." + scan.Commit
	nameStatusArgs := diffGitArgs(diffDir, rangeSpec, scan.SubPath, "--name-status")
	nameStatus, err := git(ctx, nameStatusArgs...)
	if err != nil {
		return nil, "", "could not list changed files: " + strings.TrimSpace(nameStatus)
	}
	changed := parseChangedFiles(nameStatus)
	if len(changed) == 0 {
		return nil, "", "diff is empty"
	}
	if len(changed) > maxDiffChangedFileRows {
		return nil, "", fmt.Sprintf("diff changed %d files; limit is %d", len(changed), maxDiffChangedFileRows)
	}

	patchArgs := diffGitArgs(diffDir, rangeSpec, scan.SubPath)
	patch, err := git(ctx, patchArgs...)
	if err != nil {
		return nil, "", "could not generate diff: " + strings.TrimSpace(patch)
	}
	if len(patch) > maxDiffPatchBytes {
		return nil, "", fmt.Sprintf("diff patch is %d bytes; limit is %d", len(patch), maxDiffPatchBytes)
	}
	return changed, patch, ""
}

func (w *Worker) diffBaseline(scan *db.Scan) (db.Scan, bool) {
	// Not(map) lets GORM's dialector quote the reserved-word column
	// (`commit` on SQLite, "commit" on Postgres) instead of hardcoding one style.
	q := db.ProductionScans(w.DB).Where("repository_id = ? AND status = ?", scan.RepositoryID, db.ScanDone).
		Not(map[string]any{"commit": ""})
	if scan.DiffBaseScanID != nil {
		q = q.Where("id = ?", *scan.DiffBaseScanID)
	} else {
		q = q.Where("COALESCE(exploration_mode, '') = ''").Where("skill_name = ? AND sub_path = ? AND ref = ? AND focus_area = ? AND id <> ?", scan.SkillName, scan.SubPath, scan.Ref, scan.FocusArea, scan.ID).
			Order("id desc")
	}
	var baseline db.Scan
	if err := q.First(&baseline).Error; err != nil {
		return db.Scan{}, false
	}
	if baseline.RepositoryID != scan.RepositoryID || baseline.SubPath != scan.SubPath || baseline.Ref != scan.Ref {
		return db.Scan{}, false
	}
	if baseline.ExplorationMode != "" || baseline.SkillName != scan.SkillName || baseline.FocusArea != scan.FocusArea {
		return db.Scan{}, false
	}
	return baseline, true
}

func diffGitArgs(diffDir, rangeSpec, subPath string, opts ...string) []string {
	args := []string{"-C", diffDir, "diff"}
	args = append(args, opts...)
	args = append(args, "--find-renames", rangeSpec)
	if pathspec := diffSubPathspec(subPath); pathspec != "" {
		args = append(args, "--", pathspec)
	}
	return args
}

func diffSubPathspec(subPath string) string {
	subPath = filepath.ToSlash(filepath.Clean(strings.TrimSpace(subPath)))
	if subPath == "." || subPath == ".." || strings.HasPrefix(subPath, "../") {
		return ""
	}
	return strings.TrimPrefix(subPath, "/")
}

func (w *Worker) fallbackDiffScan(scan *db.Scan, reason string) {
	scan.RescanMode = db.ScanRescanModeFull
	scan.DiffBaseScanID = nil
	scan.DiffBaseCommit = ""
	scan.DiffThreatModelScanID = nil
	scan.DiffStats = ""
	// A fallback ran as a full scan, and a full scan has no enumerable
	// scope until #20's work manifest exists, so the honest verdict is
	// unknown rather than complete.
	setCoverage(scan, coverage.Record{
		RequestedMode:  db.ScanRescanModeDiff,
		ActualMode:     db.ScanRescanModeFull,
		FallbackReason: reason,
		Completeness:   coverage.CompletenessUnknown,
		Reason:         "no enumerable scope for a full scan",
	})
	if err := w.DB.Model(scan).Updates(map[string]any{
		"rescan_mode":               db.ScanRescanModeFull,
		"diff_base_scan_id":         nil,
		"diff_base_commit":          "",
		"diff_threat_model_scan_id": nil,
		"diff_stats":                "",
		"coverage":                  scan.Coverage,
		"completeness":              scan.Completeness,
	}).Error; err != nil && w.Log != nil {
		w.Log.Warn("save diff rescan fallback", "scan", scan.ID, "reason", reason, "err", err)
	}
}

func stageDiffFiles(workRoot, patch string, changed []changedFile) error {
	if err := os.WriteFile(filepath.Join(workRoot, diffPatchFile), []byte(patch), filePerm); err != nil {
		return fmt.Errorf("stage diff patch: %w", err)
	}
	raw, err := json.MarshalIndent(changed, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(workRoot, changedFilesFile), raw, filePerm); err != nil {
		return fmt.Errorf("stage changed files: %w", err)
	}
	return nil
}

func (w *Worker) stageOldThreatModel(workRoot string, scan *db.Scan) (*uint, error) {
	var tm db.Scan
	err := w.DB.Where("repository_id = ? AND skill_name = ? AND status = ? AND report <> ''", scan.RepositoryID, "threat-model", db.ScanDone).
		Where("id <> ?", scan.ID).
		Order("id desc").
		First(&tm).Error
	if err != nil {
		return nil, nil
	}
	// Promotions live only in the repository contract; any promoted_from in a
	// raw report was copied or forged by the model and could outlive retirement.
	report := feedbackpromotion.StripPromoted(tm.Report)
	if err := os.WriteFile(filepath.Join(workRoot, oldThreatModelFile), []byte(report), filePerm); err != nil {
		return nil, fmt.Errorf("stage old threat model: %w", err)
	}
	return &tm.ID, nil
}

func parseChangedFiles(raw string) []changedFile {
	var out []changedFile
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < nameStatusMinColumns {
			continue
		}
		status := parts[0]
		if status == "" {
			continue
		}
		if strings.HasPrefix(status, "R") && len(parts) >= nameStatusRenameCols {
			out = append(out, changedFile{Status: "R", Old: parts[1], Path: parts[2]})
			continue
		}
		out = append(out, changedFile{Status: status[:1], Path: parts[1]})
	}
	return out
}

func countChangedStatuses(changed []changedFile) map[string]int {
	out := map[string]int{}
	for _, f := range changed {
		out[f.Status]++
	}
	return out
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func uintValue(v *uint) uint {
	if v == nil {
		return 0
	}
	return *v
}

// setCoverage renders a coverage record onto the scan and keeps the indexed
// Completeness column in step with it, so the two can never disagree.
func setCoverage(scan *db.Scan, rec coverage.Record) {
	rec.CapPreflight()
	raw, err := coverage.Marshal(rec)
	if err != nil {
		return
	}
	scan.Coverage = raw
	scan.Completeness = rec.Completeness
	if scan.Completeness == "" {
		scan.Completeness = coverage.CompletenessUnknown
	}
}

// changedPaths is the staged diff's file set as a plain path list, which is
// what a receipt reconciliation matches against. Renames are recorded under
// their new path, matching how the skill sees the tree at the head commit.
func changedPaths(changed []changedFile) []string {
	if len(changed) == 0 {
		return nil
	}
	paths := make([]string, 0, len(changed))
	for _, f := range changed {
		if f.Path != "" {
			paths = append(paths, f.Path)
		}
	}
	return paths
}
