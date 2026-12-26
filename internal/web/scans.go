package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"scrutineer/internal/coverage"
	"scrutineer/internal/db"
	"scrutineer/internal/worker"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const scanListColumns = `scans.id, scans.repository_id, scans.skill_id, scans.skill_name,
	scans.kind, scans.ref, scans.status, scans.max_turns_hit, scans.cost_capped,
	scans.completeness, scans.sub_path, scans.focus_area, scans.scan_group,
	scans.findings_count, scans.model, scans.cost_usd, scans.input_tokens, scans.output_tokens,
	scans.cache_read_tokens, scans.cache_write_tokens, scans.started_at, scans.finished_at,
	scans.candidate_of_scan_id, scans.candidate_experiment`

func (s *Server) jobs(w http.ResponseWriter, r *http.Request) {
	completeness, err := parseScanCompletenessFilter(r.URL.Query().Get("completeness"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	skillFilter := parseScanSkillFilter(r.URL.Query().Get("skill"))
	r = requestWithScanSkillFilter(r, skillFilter.value())
	q := skillFilter.apply(s.DB.Model(&db.Scan{}))
	q = applyScanCompletenessFilter(q, completeness)
	status := r.URL.Query().Get(statusKey)
	if status != "" {
		q = q.Where("status = ?", status)
	}
	group := r.URL.Query().Get("group")
	if group != "" {
		q = q.Where("scan_group = ?", group)
	}
	// Bulk retry skips candidates, so a list of failed candidates alone has nothing for it to retry.
	var failedProduction int64
	if status == string(db.ScanFailed) {
		db.ProductionScans(q.Session(&gorm.Session{})).Count(&failedProduction)
	}

	sortCol, dir := splitSort(r.URL.Query().Get("sort"))
	switch sortCol {
	case "id":
		q = q.Order(orderByExpr("scans.id", dir, true))
	case "skill":
		q = q.Order(orderByExpr("skill_name", dir, false)).Order("scans.id desc")
	case statusKey:
		q = q.Order(orderByExpr("status", dir, false)).Order("scans.id desc")
	case sortRepository:
		// Backtick quoting is invalid on Postgres; let GORM quote the column.
		const repositoryNameColumn = "name"
		q = q.Joins("Repository", s.DB.Select("id", "name")).
			Order(clause.OrderByColumn{Column: clause.Column{Table: "Repository", Name: repositoryNameColumn}, Desc: wantDesc(dir, false)}).
			Order("scans.id desc")
	case "findings":
		// findings_count is a denormalised column on the scan row.
		q = q.Order(orderByExpr("findings_count", dir, true)).Order("scans.id desc")
	default:
		sortCol, dir = defaultSort, ""
		q = q.Order("status_priority, scans.id desc")
	}
	sort := joinSort(sortCol, dir)

	var total int64
	q.Count(&total)
	page := paginate(r, total)

	var scans []db.Scan
	q.Select(scanListColumns).Preload("Repository", func(tx *gorm.DB) *gorm.DB {
		return tx.Select("id", "name")
	}).
		Limit(perPage).Offset((page.N - 1) * perPage).Find(&scans)

	skillNames := s.scanSkillNames()
	stats := s.scanListStats()

	anySubPath, anyFocusArea, anyCompleteness := false, false, completeness != ""
	for _, sc := range scans {
		anySubPath = anySubPath || sc.SubPath != ""
		anyFocusArea = anyFocusArea || sc.FocusArea != ""
		anyCompleteness = anyCompleteness || sc.Completeness == coverage.CompletenessComplete || sc.Completeness == coverage.CompletenessPartial
	}
	data := map[string]any{
		"Scans": scans, "Page": page, "FailedProductionCount": failedProduction,
		"Skill": skillFilter.value(), "SkillLabel": skillFilter.label(),
		"Status": status, "Sort": sort, "Skills": skillNames,
		"Completeness": completeness,
		"Group":        group,
		"AnySubPath":   anySubPath, "AnyFocusArea": anyFocusArea, "AnyCompleteness": anyCompleteness,
		"QueuedCount": stats.QueuedCount, "PausedCount": stats.PausedCount,
		"AccountPausedCount": stats.AccountPausedCount,
		"NextAccountResume":  stats.NextAccountResume,
		"ModelDowngraded":    s.Worker.ShouldDowngradeModel(),
		"OveragePaused":      s.Worker.ShouldPauseOnOverage(),
	}
	// The page's own SSE listener re-requests this URL when a scan changes, so
	// an htmx request gets the table alone and keeps the operator's scroll,
	// filters and sort instead of reloading the whole page.
	if isHX(r) {
		s.render(w, r, "job_list.html", data)
		return
	}
	s.render(w, r, "jobs.html", data)
}

func parseScanCompletenessFilter(raw string) (string, error) {
	switch raw {
	case "", coverage.CompletenessComplete, coverage.CompletenessPartial, coverage.CompletenessUnknown:
		return raw, nil
	default:
		return "", errors.New("invalid completeness filter: expected complete, partial or unknown")
	}
}

func applyScanCompletenessFilter(q *gorm.DB, value string) *gorm.DB {
	switch value {
	case "":
		return q
	case coverage.CompletenessUnknown:
		// Older scans have no indexed verdict; they make no completeness claim.
		return q.Where("(scans.completeness IN ? OR scans.completeness IS NULL)", []string{value, ""})
	default:
		return q.Where("scans.completeness = ?", value)
	}
}

type scanSkillFilter struct {
	names []string
}

func parseScanSkillFilter(raw string) scanSkillFilter {
	seen := make(map[string]struct{})
	names := make([]string, 0)
	for _, name := range strings.Split(raw, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return scanSkillFilter{names: names}
}

func (f scanSkillFilter) apply(q *gorm.DB) *gorm.DB {
	switch len(f.names) {
	case 0:
		return q
	case 1:
		return q.Where("skill_name = ?", f.names[0])
	default:
		return q.Where("skill_name IN ?", f.names)
	}
}

func (f scanSkillFilter) value() string {
	return strings.Join(f.names, ",")
}

func (f scanSkillFilter) label() string {
	if len(f.names) == 1 {
		return f.names[0]
	}
	if len(f.names) > 1 {
		return fmt.Sprintf("%d skills", len(f.names))
	}
	return ""
}

// requestWithScanSkillFilter gives pagination and sortable headers the same
// canonical filter used by the SQL query. Clone before rewriting RawQuery so
// middleware and callers retaining the original request do not observe a
// handler-local normalization.
func requestWithScanSkillFilter(r *http.Request, value string) *http.Request {
	r = r.Clone(r.Context())
	query := r.URL.Query()
	if value == "" {
		query.Del("skill")
	} else {
		query.Set("skill", value)
	}
	r.URL.RawQuery = query.Encode()
	return r
}

type scanListStats struct {
	QueuedCount        int64
	PausedCount        int64
	AccountPausedCount int64
	NextAccountResume  *time.Time
}

func (s *Server) scanListStats() scanListStats {
	var stats scanListStats
	// All three counts are over queued+paused rows only, so bound the
	// aggregate to those two statuses and let the status index skip the
	// terminal history (#694).
	s.DB.Model(&db.Scan{}).
		Where("status IN (?, ?)", db.ScanQueued, db.ScanPaused).
		Select(
			"COUNT(CASE WHEN status = ? THEN 1 END) AS queued_count, "+
				"COUNT(CASE WHEN status = ? THEN 1 END) AS paused_count, "+
				"COUNT(CASE WHEN status = ? AND error LIKE ? THEN 1 END) AS account_paused_count",
			db.ScanQueued,
			db.ScanPaused,
			db.ScanPaused,
			worker.AccountPausePrefix+"%",
		).
		Scan(&stats)
	var next db.Scan
	s.DB.Select("id", "paused_until").
		Where("status = ? AND error LIKE ? AND paused_until IS NOT NULL", db.ScanPaused, worker.AccountPausePrefix+"%").
		Order("paused_until ASC").
		Limit(1).
		Find(&next)
	stats.NextAccountResume = next.PausedUntil
	return stats
}

const skillNamesCacheTTL = 30 * time.Second

func (s *Server) scanSkillNames() []string {
	s.skillNamesMu.Lock()
	defer s.skillNamesMu.Unlock()
	if time.Now().Before(s.skillNamesTTL) {
		return s.skillNamesCache
	}
	var names []string
	s.DB.Model(&db.Scan{}).Where("skill_name != ''").Distinct("skill_name").
		Order("skill_name").Pluck("skill_name", &names)
	s.skillNamesCache = names
	s.skillNamesTTL = time.Now().Add(skillNamesCacheTTL)
	return names
}

func (s *Server) scanShow(w http.ResponseWriter, r *http.Request) {
	var scan db.Scan
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.DB.Preload("Repository").Preload("Findings").First(&scan, id).Error; err != nil {
		http.NotFound(w, r)
		return
	}
	skill := loadScanReportSkill(s.DB, &scan)
	label := scan.SkillName
	if label == "" {
		label = scan.Kind
	}
	groupCap, groupSpend := s.scanGroupBudget(scan.ScanGroup)
	data := map[string]any{
		pageTitleKey:         fmt.Sprintf("Scan #%d · %s · %s", scan.ID, label, scan.Repository.Name),
		"Scan":               scan,
		"GroupCostCap":       groupCap,
		"GroupSpend":         groupSpend,
		"Investigation":      scanInvestigationReport(scan),
		"Diff":               parseScanDiffView(scan),
		"DisclosureReviewID": s.disclosureReviewFindingID(scan),
		"CanExportReport":    hasExportableScanReport(s.DB, &scan, skill),
	}
	if scan.IsCandidate() {
		c, err := buildCandidateComparison(s.DB, scan)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		data["Comparison"] = c
	}
	s.render(w, r, "scan_show.html", data)
}

// scanGroupBudget returns the group's shared cap and what its scans have
// spent so far. Both are 0 when the group has no budget.
func (s *Server) scanGroupBudget(group string) (limit, spent float64) {
	limit, err := db.ScanGroupBudgetFor(s.DB, group)
	if err != nil || limit <= 0 {
		return 0, 0
	}
	spent, err = db.ScanGroupSpend(s.DB, group, 0)
	if err != nil {
		return limit, 0
	}
	return limit, spent
}

func (s *Server) disclosureReviewFindingID(scan db.Scan) uint {
	if scan.Status != db.ScanDone || !discloseScanGeneratedDraft(scan) {
		return 0
	}
	var finding db.Finding
	if err := s.DB.Select("id", "disclosure_draft").First(&finding, *scan.FindingID).Error; err != nil || strings.TrimSpace(finding.DisclosureDraft) == "" {
		return 0
	}
	return finding.ID
}

// scanDiffView is the parsed diff-rescan metadata for the scan page,
// merged from the two JSON blobs the worker writes: Coverage (requested vs
// actual mode plus a fallback reason) and DiffStats (changed-file list and
// patch size). Nil when the scan carried neither.
type scanDiffView struct {
	RequestedMode  string
	ActualMode     string
	FallbackReason string
	// Completeness and CompletenessReason come from the same coverage
	// record and say how much of the intended scope the scan reached.
	Completeness       string
	CompletenessReason string
	ChangedFiles       int
	PatchBytes         int64
	Files              []scanDiffFile
}

type scanDiffFile struct {
	Status string `json:"status"`
	Path   string `json:"path"`
	Old    string `json:"old"`
}

// StatusName expands the git --name-status letter to a word so the
// changed-files table reads without a legend. Rename/copy carry a
// similarity score suffix (R100, C075) which is dropped here; the
// old→new path already conveys the rename.
func (f scanDiffFile) StatusName() string {
	if f.Status == "" {
		return ""
	}
	switch f.Status[0] {
	case 'A':
		return "added"
	case 'M':
		return "modified"
	case 'D':
		return "deleted"
	case 'R':
		return "renamed"
	case 'C':
		return "copied"
	case 'T':
		return "type change"
	}
	return f.Status
}

// Linkable reports whether the file exists at the head commit and so can
// be linked through the in-app blob route. Deleted files only existed at
// the base commit.
func (f scanDiffFile) Linkable() bool {
	return f.Status != "" && f.Status[0] != 'D'
}

func parseScanDiffView(scan db.Scan) *scanDiffView {
	if scan.Coverage == "" && scan.DiffStats == "" {
		return nil
	}
	var v scanDiffView
	if rec, ok := coverage.Parse(scan.Coverage); ok {
		v.RequestedMode = rec.RequestedMode
		v.ActualMode = rec.ActualMode
		v.FallbackReason = rec.FallbackReason
		v.Completeness = rec.Completeness
		v.CompletenessReason = rec.Reason
	}
	if scan.DiffStats != "" {
		var stats struct {
			ChangedFiles int            `json:"changed_files"`
			PatchBytes   int64          `json:"patch_bytes"`
			Files        []scanDiffFile `json:"files"`
		}
		if json.Unmarshal([]byte(scan.DiffStats), &stats) == nil {
			v.ChangedFiles = stats.ChangedFiles
			v.PatchBytes = stats.PatchBytes
			v.Files = stats.Files
		}
	}
	return &v
}

func (s *Server) scanRetry(w http.ResponseWriter, r *http.Request) {
	scan, ok := loadByID[db.Scan](s, w, r)
	if !ok {
		return
	}
	if scan.Kind != worker.JobSkill || scan.SkillID == nil {
		http.Error(w, "scan cannot be retried: no skill reference", http.StatusBadRequest)
		return
	}
	sessionID, resumeOf := s.resumeOpts(scan)
	newID, err := s.enqueueSkillWith(r.Context(), scan.RepositoryID, *scan.SkillID, ScanOpts{
		AuditRetry:           true,
		Model:                retryModel(scan),
		Effort:               scan.Effort,
		FindingID:            scan.FindingID,
		RemediationAttemptID: scan.RemediationAttemptID,
		SubPath:              scan.SubPath,
		ScopeMode:            scan.ScopeMode,
		Ref:                  scan.Ref,
		Profile:              scan.Profile,
		EgressPolicy:         scan.EgressPolicy,
		MaxCostUSD:           scan.MaxCostUSD,
		RescanMode:           scan.RescanMode,
		DiffBaseScanID:       scan.DiffBaseScanID,
		ScanGroup:            scan.ScanGroup,
		FocusArea:            scan.FocusArea,
		TriageScanID:         scan.TriageScanID,
		FallbackFromScanID:   scan.FallbackFromScanID,
		ExplorationMode:      scan.ExplorationMode,
		ExplorationPath:      scan.ExplorationPath,
		SessionID:            sessionID,
		ResumedFromScanID:    resumeOf,
		ParentScanID:         &scan.ID,
		VerificationFeedback: scan.VerificationFeedback,
		// An ingest scan's input is the uploaded payload, not ./src;
		// without it the retry stages no import/report and the model
		// runs against a missing file.
		ImportPayload: scan.ImportPayload,
	})
	if err != nil {
		if errors.Is(err, db.ErrFindingNonViable) {
			http.Error(w, err.Error(), http.StatusPreconditionFailed)
			return
		}
		if errors.Is(err, ErrUnknownEgressPolicy) || errors.Is(err, ErrInvalidMaxCost) || errors.Is(err, ErrCandidateRefused) {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/scans/%d", newID))
}

// retryModel is the model a retry asks for. A scan that failed without using a
// token may have failed on the model itself, so it asks for none and gets the
// skill's current tier mapping. A candidate keeps the model its experiment pins.
func retryModel(scan db.Scan) string {
	spent := scan.InputTokens + scan.OutputTokens + scan.CacheReadTokens + scan.CacheWriteTokens
	if scan.Status == db.ScanFailed && spent == 0 && scan.CandidateOfScanID == nil {
		return ""
	}
	return scan.Model
}

// resumeOpts decides whether a retry of scan should resume its harness
// session. Failed scans and soft-success scans that hit max turns are
// resumable when they captured a session; ordinary done/cancelled scans, or
// scans that never reached the model, retry fresh. ResumedFromScanID is pinned
// to the lineage root so a chain of retries all reuse one workspace and
// session rather than forking a new one each time.
//
// A scan whose recorded Backend differs from the running server's -backend
// also retries fresh: the session id belongs to a different agent CLI
// (e.g. a codex thread id passed to claude --resume would fail), so drop it
// rather than wedge the retry lineage. An empty scan.Backend (rows predating
// the column, or the local runner which sets none) is treated as claude,
// since claude was the only backend before the column existed and the local
// runner is claude-only.
func (s *Server) resumeOpts(scan db.Scan) (sessionID string, resumeOf *uint) {
	if !scan.Resumable() {
		return "", nil
	}
	scanBackend := scan.Backend
	if scanBackend == "" {
		// Rows predating the column, and LocalClaude runs, are claude sessions.
		scanBackend = "claude"
	}
	if s.Backend != "" && scanBackend != s.Backend {
		s.Log.Info("retry: backend changed since scan ran; starting fresh instead of resuming",
			"scan", scan.ID, "scan_backend", scanBackend, "server_backend", s.Backend)
		return "", nil
	}
	root := scan.ID
	if scan.ResumedFromScanID != nil && *scan.ResumedFromScanID != 0 {
		root = *scan.ResumedFromScanID
	}
	return scan.SessionID, &root
}

func (s *Server) scansRetryFailed(w http.ResponseWriter, r *http.Request) {
	completeness, err := parseScanCompletenessFilter(r.URL.Query().Get("completeness"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	skillFilter := parseScanSkillFilter(r.URL.Query().Get("skill"))
	repoID, _ := strconv.Atoi(r.URL.Query().Get("repository"))
	// Candidate scans are retried one at a time from their own page.
	q := db.ProductionScans(skillFilter.apply(s.DB.Model(&db.Scan{}).
		Where("status = ? AND kind = ? AND skill_id IS NOT NULL", db.ScanFailed, worker.JobSkill)))
	q = applyScanCompletenessFilter(q, completeness)
	group := r.URL.Query().Get("group")
	if group != "" {
		q = q.Where("scan_group = ?", group)
	}
	if repoID > 0 {
		q = q.Where("repository_id = ?", repoID)
	}

	var totalFailed int64
	q.Count(&totalFailed)

	// Skip a failed scan when a newer queued/running/done/failed/paused scan
	// supersedes the same (repository, skill, sub_path, ref, finding_id) tuple.
	// An unscoped focus area supersedes and is superseded by any area, while two
	// scoped runs only supersede each other when their areas match. Cancelled is
	// deliberately absent: a user-cancelled newer run must not block retrying an
	// older genuine failure. A candidate never supersedes, since it is not a
	// production run even when it shares the tuple.
	var scans []db.Scan
	err = q.Select("id, repository_id, skill_id, model, effort, finding_id, remediation_attempt_id, sub_path, scope_mode, ref, profile, egress_policy, max_cost_usd, rescan_mode, diff_base_scan_id, scan_group, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, focus_area, triage_scan_id, fallback_from_scan_id, exploration_mode, exploration_path, backend, status, session_id, resumed_from_scan_id, import_payload, verification_feedback").
		Where(`NOT EXISTS (
			SELECT 1 FROM scans n
			WHERE n.id > scans.id
			  AND n.repository_id = scans.repository_id
			  AND COALESCE(n.skill_id, 0) = COALESCE(scans.skill_id, 0)
			  AND COALESCE(n.sub_path, '') = COALESCE(scans.sub_path, '')
			  AND COALESCE(n.ref, '') = COALESCE(scans.ref, '')
			  AND COALESCE(n.finding_id, 0) = COALESCE(scans.finding_id, 0)
			  AND (
				COALESCE(n.focus_area, '') = COALESCE(scans.focus_area, '')
				OR COALESCE(n.focus_area, '') = ''
				OR COALESCE(scans.focus_area, '') = ''
			  )
			  AND n.status IN ?
			  AND n.candidate_of_scan_id IS NULL
		)`, []db.ScanStatus{db.ScanQueued, db.ScanRunning, db.ScanDone, db.ScanFailed, db.ScanPaused}).
		Find(&scans).Error
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var retried, errored int
	for _, sc := range scans {
		sessionID, resumeOf := s.resumeOpts(sc)
		parent := sc.ID
		if _, err := s.enqueueSkillWith(r.Context(), sc.RepositoryID, *sc.SkillID, ScanOpts{
			AuditRetry:           true,
			Model:                retryModel(sc),
			Effort:               sc.Effort,
			FindingID:            sc.FindingID,
			RemediationAttemptID: sc.RemediationAttemptID,
			SubPath:              sc.SubPath,
			ScopeMode:            sc.ScopeMode,
			Ref:                  sc.Ref,
			Profile:              sc.Profile,
			EgressPolicy:         sc.EgressPolicy,
			MaxCostUSD:           sc.MaxCostUSD,
			RescanMode:           sc.RescanMode,
			DiffBaseScanID:       sc.DiffBaseScanID,
			ScanGroup:            sc.ScanGroup,
			FocusArea:            sc.FocusArea,
			TriageScanID:         sc.TriageScanID,
			FallbackFromScanID:   sc.FallbackFromScanID,
			ExplorationMode:      sc.ExplorationMode,
			ExplorationPath:      sc.ExplorationPath,
			SessionID:            sessionID,
			ResumedFromScanID:    resumeOf,
			ParentScanID:         &parent,
			VerificationFeedback: sc.VerificationFeedback,
			ImportPayload:        sc.ImportPayload,
		}); err != nil {
			if errors.Is(err, db.ErrFindingNonViable) {
				continue
			}
			errored++
			continue
		}
		retried++
	}
	skipped := int(totalFailed) - retried - errored

	setFlash(w, retryFailedToast(retried, skipped, errored))
	// Repo-scoped retries return to that repo's Scans tab so the operator
	// stays in context; otherwise we send them to the global jobs list
	// filtered to failed.
	target := "/scans?status=failed"
	if repoID > 0 {
		target = fmt.Sprintf("/repositories/%d#rt3", repoID)
	} else if skillFilter.value() != "" {
		target += "&skill=" + url.QueryEscape(skillFilter.value())
	}
	if repoID <= 0 && completeness != "" {
		target += "&completeness=" + url.QueryEscape(completeness)
	}
	if repoID <= 0 && group != "" {
		target += "&group=" + url.QueryEscape(group)
	}
	s.redirect(w, r, target)
}

func (s *Server) scansPauseQueued(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	changed, err := updateScansWithAudit(s.DB.Where("status = ?", db.ScanQueued), scanStatusUpdates(
		db.ScanPaused,
		"paused by user",
		&now,
		nil,
	), db.AuditEventScanPaused, db.ScanQueued, db.ScanPaused, db.SourceAnalyst)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	repos := make(map[uint]bool)
	for _, scan := range changed {
		if !repos[scan.RepositoryID] {
			s.publishScanList(scan.RepositoryID)
			repos[scan.RepositoryID] = true
		}
	}
	setFlash(w, Flash{Category: successKey, Title: fmt.Sprintf("%d queued scans paused", len(changed))})
	s.redirect(w, r, "/scans?status=paused")
}

func scanStatusUpdates(status db.ScanStatus, msg string, finishedAt *time.Time, pausedUntil *time.Time) map[string]any {
	updates := map[string]any{
		statusKey:         status,
		"status_priority": db.StatusPriorityFor(status),
		errorKey:          msg,
		"finished_at":     finishedAt,
		"paused_until":    pausedUntil,
	}
	if status.Terminal() {
		updates["api_token"] = ""
	}
	return updates
}

func (s *Server) bulkResumePaused(base *gorm.DB) ([]db.Scan, error) {
	var resumed []db.Scan
	err := base.Transaction(func(tx *gorm.DB) error {
		var paused []db.Scan
		// Opted-out repositories are excluded from both the read and the claim:
		// recording an opt-out cancels the paused scans it finds, but a scan the
		// worker pauses while that sweep runs would otherwise stay resumable.
		if err := tx.Select("id", "repository_id", "kind", "finding_id", "error", "paused_until").
			Where("status = ?", db.ScanPaused).
			Where("repository_id NOT IN (?)", s.optedOutRepoIDs()).
			Find(&paused).Error; err != nil {
			return err
		}
		if len(paused) == 0 {
			return nil
		}

		byID := make(map[uint]db.Scan, len(paused))
		for _, scan := range paused {
			byID[scan.ID] = scan
		}
		var claimed []db.Scan
		res := tx.Model(&claimed).Clauses(clause.Returning{
			Columns: []clause.Column{{Name: "id"}},
		}).Where("status = ?", db.ScanPaused).
			Where("repository_id NOT IN (?)", s.optedOutRepoIDs()).
			Updates(scanStatusUpdates(db.ScanQueued, "", nil, nil))
		if res.Error != nil {
			return res.Error
		}
		resumed = make([]db.Scan, 0, len(claimed))
		for _, scan := range claimed {
			resumed = append(resumed, byID[scan.ID])
			if err := logScanControl(tx.Session(&gorm.Session{NewDB: true}), db.AuditEventScanResumeRequested, byID[scan.ID], scanLineage{}, db.ScanPaused, db.ScanQueued, db.SourceAnalyst); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return resumed, nil
}

func (s *Server) restorePausedAfterResumeEnqueueFailure(scan db.Scan, err error) error {
	now := time.Now()
	_, restoreErr := updateScansWithAudit(s.DB.Where("id = ? AND status = ?", scan.ID, db.ScanQueued), scanStatusUpdates(
		db.ScanPaused,
		"resume failed: "+err.Error(),
		&now,
		scan.PausedUntil,
	), db.AuditEventScanResumeEnqueueFailed, db.ScanQueued, db.ScanPaused, db.SourceSystem)
	return restoreErr
}

func (s *Server) enqueueResumedScan(ctx context.Context, scan db.Scan) error {
	priority := worker.PrioScan
	if scan.FindingID != nil {
		priority = worker.PrioFinding
	}
	if err := s.Queue.Enqueue(ctx, scan.Kind, scan.ID, priority); err != nil {
		return errors.Join(err, s.restorePausedAfterResumeEnqueueFailure(scan, err))
	}
	s.publishScanRow(&scan)
	return nil
}

func (s *Server) scansResumePaused(w http.ResponseWriter, r *http.Request) {
	repoID, _ := strconv.Atoi(r.URL.Query().Get("repository"))
	q := s.DB
	if repoID > 0 {
		q = q.Where("repository_id = ?", repoID)
	}
	scans, err := s.bulkResumePaused(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var resumed, errored int
	for _, sc := range scans {
		if err := s.enqueueResumedScan(r.Context(), sc); err != nil {
			errored++
			continue
		}
		resumed++
	}
	cat := successKey
	if errored > 0 {
		cat = errorKey
	}
	setFlash(w, Flash{Category: cat, Title: fmt.Sprintf("%d paused scans resumed", resumed)})
	// Repo-scoped resumes return to that repo's Scans tab so the operator stays
	// in context; otherwise we send them to the global queued list.
	if repoID > 0 {
		s.redirect(w, r, fmt.Sprintf("/repositories/%d#rt3", repoID))
		return
	}
	s.redirect(w, r, "/scans?status=queued")
}

func (s *Server) scanResume(w http.ResponseWriter, r *http.Request) {
	scan, ok := loadByID[db.Scan](s, w, r)
	if !ok {
		return
	}
	if scan.Status != db.ScanPaused {
		http.Error(w, "scan is not paused", http.StatusBadRequest)
		return
	}
	if err := s.resumeScan(r.Context(), &scan); err != nil {
		if errors.Is(err, ErrRepoFederationOptOut) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/scans/%d", scan.ID))
}

func (s *Server) resumeScan(ctx context.Context, scan *db.Scan) error {
	// Resuming re-queues an existing row instead of going through
	// enqueueSkillWith, so the opt-out gate has to be repeated here.
	optedOut, err := s.repoFederationOptedOut(scan.RepositoryID)
	if err != nil {
		return err
	}
	if optedOut {
		return ErrRepoFederationOptOut
	}
	changed, err := updateScansWithAudit(s.DB.Where("id = ? AND status = ?", scan.ID, db.ScanPaused),
		scanStatusUpdates(db.ScanQueued, "", nil, nil), db.AuditEventScanResumeRequested, db.ScanPaused, db.ScanQueued, db.SourceAnalyst)
	if err != nil {
		return err
	}
	if len(changed) != 1 {
		return fmt.Errorf("scan %d is no longer paused", scan.ID)
	}
	return s.enqueueResumedScan(ctx, *scan)
}

func retryFailedToast(retried, skipped, errored int) Flash {
	if retried == 0 && skipped == 0 && errored == 0 {
		return Flash{Category: successKey, Title: "No failed scans to retry"}
	}
	parts := []string{fmt.Sprintf("%d retried", retried)}
	if skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", skipped))
	}
	if errored > 0 {
		parts = append(parts, fmt.Sprintf("%d errored", errored))
	}
	cat := successKey
	switch {
	case errored > 0:
		cat = errorKey
	case retried == 0:
		cat = warningKey
	}
	return Flash{Category: cat, Title: strings.Join(parts, ", ")}
}

func (s *Server) scanCancel(w http.ResponseWriter, r *http.Request) {
	scan, ok := loadByID[db.Scan](s, w, r)
	if !ok {
		return
	}
	if scan.Status.Terminal() {
		http.Error(w, "scan already finished", http.StatusBadRequest)
		return
	}
	if scan.Status == db.ScanPaused {
		http.Error(w, "scan is paused", http.StatusBadRequest)
		return
	}
	changed, err := s.cancelScanWithAudit(&scan, worker.CancelledByUser)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if changed {
		// A queued scan isn't in flight, so the worker never publishes a
		// scan-status event for it; push one ourselves so the repo Scans tab
		// and the scan page reflect the cancellation live.
		s.publishScanRow(&scan)
	}
	// Deliberately no redirect: cancelling from a list (repo Scans tab, jobs)
	// should leave the operator on that list so they can cancel the next one,
	// rather than bouncing to the scan page on every click. htmx clients get a
	// live row update over SSE; the plain-form fallback reloads the referrer.
	if isHX(r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if ref := sameOriginReferer(r); ref != "" {
		http.Redirect(w, r, ref, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/scans/%d", scan.ID), http.StatusSeeOther)
}

// sameOriginReferer returns the Referer header value only if it points back at
// this server (same host, or a host-less path). Anything else is dropped so a
// "redirect back where you came from" handler can't be turned into an open
// redirect by a forged Referer. Opaque URIs (javascript:, data:, the
// http:evil.com form) parse with an empty Host and are rejected explicitly.
func sameOriginReferer(r *http.Request) string {
	ref := r.Header.Get("Referer")
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	switch {
	case err != nil,
		u.Opaque != "",
		u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https",
		u.Host != "" && u.Host != r.Host:
		return ""
	}
	return ref
}

// settleCancelledScanGroups fires the worker's cohort-settled hook for scans
// this package flipped straight to a terminal state. A queued scan is not in
// flight, so cancelling it never reaches Worker.finalizeScan and the hook that
// tells a batch it has drained would never fire: a cohort whose last
// outstanding sibling is cancelled this way leaves every earlier sibling
// already suppressed on its account and nothing left to trigger the work.
//
// Only rows this call actually flipped are settled — the status is re-read
// rather than assumed, so a scan the worker claimed between the caller's read
// and its write is left to the worker. One member per scan_group is enough:
// the handler answers for the whole cohort, not for the sibling that happened
// to arrive last.
func (s *Server) settleCancelledScanGroups(ids ...uint) {
	if len(ids) == 0 || s.Worker == nil {
		return
	}
	var settled []db.Scan
	if err := s.DB.
		Where("id IN ? AND status = ? AND scan_group <> ''", ids, db.ScanCancelled).
		Find(&settled).Error; err != nil {
		s.Log.Warn("settle cancelled scan groups", "err", err)
		return
	}
	seen := make(map[string]bool, len(settled))
	for i := range settled {
		if seen[settled[i].ScanGroup] {
			continue
		}
		seen[settled[i].ScanGroup] = true
		s.Worker.SettleScanGroup(&settled[i])
	}
}

// groupedScanIDs returns the ids of the scans matching a condition that were
// launched as part of a batch. Ungrouped scans are dropped here rather than
// downstream so a bulk cancel of ordinary scans costs no extra work.
func (s *Server) groupedScanIDs(query string, args ...any) []uint {
	var ids []uint
	if err := s.DB.Model(&db.Scan{}).
		Where(query, args...).
		Where("scan_group <> ''").
		Pluck("id", &ids).Error; err != nil {
		s.Log.Warn("collect grouped scan ids", "err", err)
		return nil
	}
	return ids
}

// scansCancelAll cancels every queued or running scan on a repository — the
// bulk companion to the per-row Cancel button, so an operator who fired off a
// batch can stop them all in one click instead of cancelling each in turn.
func (s *Server) scansCancelAll(w http.ResponseWriter, r *http.Request) {
	repoID, _ := strconv.Atoi(r.URL.Query().Get("repository"))
	if repoID <= 0 {
		http.Error(w, "missing repository", http.StatusBadRequest)
		return
	}
	now := time.Now()
	queued, err := updateScansWithAudit(s.DB.Where("repository_id = ? AND status = ?", repoID, db.ScanQueued),
		scanStatusUpdates(db.ScanCancelled, worker.CancelledByUser, &now, nil), db.AuditEventScanCancelled, db.ScanQueued, db.ScanCancelled, db.SourceAnalyst)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	grouped := make([]uint, 0, len(queued))
	for _, scan := range queued {
		grouped = append(grouped, scan.ID)
	}
	s.settleCancelledScanGroups(grouped...)
	var scans []db.Scan
	if err := s.DB.Where("repository_id = ? AND status IN ?",
		repoID, []db.ScanStatus{db.ScanRunning}).Find(&scans).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cancelled := len(queued)
	for i := range scans {
		if _, err := s.cancelScanWithAudit(&scans[i], worker.CancelledByUser); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cancelled++
	}
	if cancelled > 0 {
		s.publishScanList(uint(repoID))
	}
	setFlash(w, Flash{Category: successKey, Title: fmt.Sprintf("%d scan(s) cancelled", cancelled)})
	// Back to the Scans tab: the redirect re-renders the table with fresh DB
	// state, so every flipped row shows "cancelled" without per-scan SSE pushes.
	// The push above is for the other pages left open on those rows.
	s.redirect(w, r, fmt.Sprintf("/repositories/%d#rt3", repoID))
}

// scanLog returns just the <pre> log block. The scan page polls this with
// hx-trigger while the scan is running so the operator can watch claude work.
func (s *Server) scanLog(w http.ResponseWriter, r *http.Request) {
	scan, ok := loadByID[db.Scan](s, w, r)
	if !ok {
		return
	}
	if scan.Status != db.ScanQueued && scan.Status != db.ScanRunning {
		// Tell htmx to do a full refresh so the report renders.
		w.Header().Set("HX-Refresh", "true")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, "scan_log.html", scan); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
