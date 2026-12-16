package web

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

const (
	repositoryReadDefaultLimit = 200
	repositoryReadMaxLimit     = 1000
)

// The read endpoints below expose the structured rows scrutineer already
// populates from prior skill scans. Skills that need context for a repo
// (verify/patch/disclose, security-deep-dive's reach and prior-art steps)
// call these instead of re-parsing the original scan reports.

func parseLimit(r *http.Request, defaultN, maxN int) (int, error) {
	query := r.URL.Query()
	if !query.Has("limit") {
		return defaultN, nil
	}
	raw := query.Get("limit")
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, errors.New("limit must be a non-negative integer")
	}
	if n > maxN {
		n = maxN
	}
	return n, nil
}

// repoScopedID parses the path id and enforces the scan-owns-repo auth
// rule for the apiList* handlers. Returns false when the response has
// already been written with a 403.
func (s *Server) repoScopedID(w http.ResponseWriter, r *http.Request) (uint, bool) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	if !s.scanOwnsRepo(r, uint(id)) {
		writeAPIError(w, http.StatusForbidden, "scan may only read its own repository")
		return 0, false
	}
	return uint(id), true
}

type maintainerResponse struct {
	ID     uint   `json:"id"`
	Login  string `json:"login"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Status string `json:"status"`
	Notes  string `json:"notes"`
}

func (s *Server) apiListMaintainers(w http.ResponseWriter, r *http.Request) {
	id, ok := s.repoScopedID(w, r)
	if !ok {
		return
	}
	rows, err := db.RepositoryMaintainers(s.DB, id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "load repository maintainers")
		return
	}
	out := make([]maintainerResponse, 0, len(rows))
	for _, m := range rows {
		out = append(out, maintainerResponse{
			ID:     m.ID,
			Login:  m.Login,
			Name:   m.Name,
			Email:  m.Email,
			Status: string(m.Status),
			Notes:  m.Notes,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

type packageResponse struct {
	ID                uint       `json:"id"`
	Name              string     `json:"name"`
	Ecosystem         string     `json:"ecosystem"`
	PURL              string     `json:"purl"`
	LatestVersion     string     `json:"latest_version"`
	Downloads         int64      `json:"downloads"`
	DependentPackages int        `json:"dependent_packages"`
	DependentRepos    int        `json:"dependent_repos"`
	RegistryURL       string     `json:"registry_url"`
	LatestReleaseAt   *time.Time `json:"latest_release_at"`
	// SubPath is the monorepo sub-package this package is attributed to (its
	// Subproject's path), when monorepo attribution linked it. Empty for a
	// repo-level package. Lets an API consumer group a monorepo's packages by
	// sub-package without a second lookup.
	SubPath string `json:"sub_path,omitempty"`
	// RiskFlags are the packages skill's supply-chain hygiene warnings for
	// this package. The evidence for each stays in the scan report.
	RiskFlags []string `json:"risk_flags,omitempty"`
}

func (s *Server) apiListPackages(w http.ResponseWriter, r *http.Request) {
	id, ok := s.repoScopedID(w, r)
	if !ok {
		return
	}
	var rows []db.Package
	s.DB.Where("repository_id = ?", id).Order("dependent_repos desc, downloads desc").Find(&rows)
	// Resolve each linked package's sub-package path in one query rather than
	// per row.
	subPaths := map[uint]string{}
	var subs []db.Subproject
	s.DB.Select("id", "path").Where("repository_id = ?", id).Find(&subs)
	for _, sp := range subs {
		subPaths[sp.ID] = sp.Path
	}
	out := make([]packageResponse, 0, len(rows))
	for _, p := range rows {
		resp := packageResponse{
			ID:                p.ID,
			Name:              p.Name,
			Ecosystem:         p.Ecosystem,
			PURL:              p.PURL,
			LatestVersion:     p.LatestVersion,
			Downloads:         p.Downloads,
			DependentPackages: p.DependentPackages,
			DependentRepos:    p.DependentRepos,
			RegistryURL:       p.RegistryURL,
			LatestReleaseAt:   p.LatestReleaseAt,
			RiskFlags:         db.PackageRiskFlags(p.RiskFlags),
		}
		if p.SubprojectID != nil {
			resp.SubPath = subPaths[*p.SubprojectID]
		}
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, out)
}

type advisoryResponse struct {
	ID             uint       `json:"id"`
	UUID           string     `json:"uuid"`
	URL            string     `json:"url"`
	Title          string     `json:"title"`
	Severity       string     `json:"severity"`
	CVSSScore      float64    `json:"cvss_score"`
	Classification string     `json:"classification"`
	Packages       string     `json:"packages"`
	PublishedAt    *time.Time `json:"published_at"`
	WithdrawnAt    *time.Time `json:"withdrawn_at"`
}

func (s *Server) apiListAdvisories(w http.ResponseWriter, r *http.Request) {
	id, ok := s.repoScopedID(w, r)
	if !ok {
		return
	}
	var rows []db.Advisory
	s.DB.Where("repository_id = ?", id).Order("cvss_score desc").Find(&rows)
	out := make([]advisoryResponse, 0, len(rows))
	for _, a := range rows {
		out = append(out, advisoryResponse{
			ID:             a.ID,
			UUID:           a.UUID,
			URL:            a.URL,
			Title:          a.Title,
			Severity:       a.Severity,
			CVSSScore:      a.CVSSScore,
			Classification: a.Classification,
			Packages:       a.Packages,
			PublishedAt:    a.PublishedAt,
			WithdrawnAt:    a.WithdrawnAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

type dependentResponse struct {
	ID             uint   `json:"id"`
	Name           string `json:"name"`
	Ecosystem      string `json:"ecosystem"`
	PURL           string `json:"purl"`
	RepositoryURL  string `json:"repository_url"`
	Downloads      int64  `json:"downloads"`
	DependentRepos int    `json:"dependent_repos"`
	RegistryURL    string `json:"registry_url"`
	LatestVersion  string `json:"latest_version"`
}

func (s *Server) apiListDependents(w http.ResponseWriter, r *http.Request) {
	id, ok := s.repoScopedID(w, r)
	if !ok {
		return
	}
	limit, err := parseLimit(r, repositoryReadDefaultLimit, repositoryReadMaxLimit)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	var rows []db.Dependent
	s.DB.Where("repository_id = ?", id).Order("dependent_repos desc").Limit(limit).Find(&rows)
	out := make([]dependentResponse, 0, len(rows))
	for _, d := range rows {
		out = append(out, dependentResponse{
			ID:             d.ID,
			Name:           d.Name,
			Ecosystem:      d.Ecosystem,
			PURL:           d.PURL,
			RepositoryURL:  d.RepositoryURL,
			Downloads:      d.Downloads,
			DependentRepos: d.DependentRepos,
			RegistryURL:    d.RegistryURL,
			LatestVersion:  d.LatestVersion,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

type dependencyResponse struct {
	ID                    uint   `json:"id"`
	Name                  string `json:"name"`
	Ecosystem             string `json:"ecosystem"`
	PURL                  string `json:"purl"`
	Requirement           string `json:"requirement"`
	RequirementUnresolved bool   `json:"requirement_unresolved"`
	RequirementResolution string `json:"requirement_resolution"`
	DependencyType        string `json:"dependency_type"`
	ManifestPath          string `json:"manifest_path"`
	ManifestKind          string `json:"manifest_kind"`
}

func (s *Server) apiListDependencies(w http.ResponseWriter, r *http.Request) {
	id, ok := s.repoScopedID(w, r)
	if !ok {
		return
	}
	limit, err := parseLimit(r, repositoryReadDefaultLimit, repositoryReadMaxLimit)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	var rows []db.Dependency
	s.DB.Where("repository_id = ?", id).Order("ecosystem, name").Limit(limit).Find(&rows)
	out := make([]dependencyResponse, 0, len(rows))
	for _, d := range rows {
		out = append(out, dependencyResponse{
			ID:                    d.ID,
			Name:                  d.Name,
			Ecosystem:             d.Ecosystem,
			PURL:                  d.PURL,
			Requirement:           d.Requirement,
			RequirementUnresolved: d.RequirementUnresolved,
			RequirementResolution: d.RequirementResolution,
			DependencyType:        d.DependencyType,
			ManifestPath:          d.ManifestPath,
			ManifestKind:          d.ManifestKind,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// apiListDependencyFindings returns notified or published findings on any
// library repository whose published package appears in this repository's
// dependency list. The caller's dependency rows select candidate libraries,
// but unpublished findings never cross the repository boundary.
func (s *Server) apiListDependencyFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := s.repoScopedID(w, r)
	if !ok {
		return
	}
	rows, err := db.DependencyFindings(s.DB, id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sev := r.URL.Query().Get("severity"); sev != "" {
		filtered := rows[:0]
		for _, row := range rows {
			if row.Severity == sev {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	writeJSON(w, http.StatusOK, rows)
}

// apiListFindings returns the findings for a repository across every scan.
// Scoped to the authenticated scan's repository; severity filter optional.
func (s *Server) apiListFindings(w http.ResponseWriter, r *http.Request) {
	id, ok := s.repoScopedID(w, r)
	if !ok {
		return
	}
	skill := r.URL.Query().Get("skill")
	sg := r.URL.Query().Get("scan_group")
	q := s.DB.Where("repository_id = ?", id)
	if skill != "" || sg != "" {
		// skill_name and scan_group live on scans, but keep repository_id
		// inside the subquery so a guessed group never leaks another repo's findings.
		scans := s.DB.Model(&db.Scan{}).Select("id").Where("repository_id = ?", id)
		if skill != "" {
			scans = scans.Where("skill_name = ?", skill)
		}
		if sg != "" {
			scans = scans.Where("scan_group = ?", sg)
		}
		q = s.DB.Where("scan_id IN (?)", scans)
	}
	if caller := scanFromRequest(r); caller.IsCandidate() {
		q = q.Where("scan_id IN (?)", tokenVisibleScans(s.DB.Model(&db.Scan{}).Select("id").Where("repository_id = ?", id), caller))
	}
	q = q.Order("id desc")
	if sev := r.URL.Query().Get("severity"); sev != "" {
		q = q.Where("severity = ?", sev)
	}
	if status := r.URL.Query().Get(statusKey); status != "" {
		q = q.Where("status = ?", status)
	}
	q = filterBySubPath(q, r.URL.Query().Get("sub_path"))
	var rows []db.Finding
	q.Select(findingSummaryColumns).Find(&rows)
	out := make([]map[string]any, 0, len(rows))
	for _, f := range rows {
		out = append(out, findingSummary(f))
	}
	writeJSON(w, http.StatusOK, out)
}

// apiStreamFinding records one finding mid-scan into the concurrent-finding
// log so siblings in the same scan_group can read it before this scan
// completes. The body is a single finding in the report.json finding
// shape; the scan's identity is stamped from the bearer token, not the body.
func (s *Server) apiStreamFinding(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.repoScopedID(w, r); !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := s.Worker.PersistStreamedFinding(scanFromRequest(r), body)
	if captureErr, ok := errors.AsType[*worker.PoCCaptureError](err); ok {
		s.Log.Warn("capture streamed PoC", "finding", f.ID, "err", captureErr)
		summary := findingSummary(*f)
		summary["poc_capture_error"] = captureErr.Error()
		writeJSON(w, http.StatusCreated, summary)
		return
	}
	if errors.Is(err, worker.ErrInvalidFinding) {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, findingSummary(*f))
}

// apiGetFinding returns one finding plus its six-step prose and a link back
// to the scan that produced it.
func (s *Server) apiGetFinding(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	var f db.Finding
	if err := s.DB.First(&f, id).Error; err != nil {
		writeAPIError(w, http.StatusNotFound, "finding not found")
		return
	}
	if !s.scanOwnsRepo(r, f.RepositoryID) {
		writeAPIError(w, http.StatusForbidden, "scan may only read findings on its own repository")
		return
	}
	summary := findingSummary(f)
	summary["summary"] = f.Summary
	summary["trace"] = f.Trace
	summary["boundary"] = f.Boundary
	summary["validation"] = f.Validation
	summary["prior_art"] = f.PriorArt
	summary["reach"] = f.Reach
	summary["rating"] = f.Rating
	summary["disclosure_draft"] = f.DisclosureDraft
	summary["disclosure_title"] = f.DisclosureTitle
	summary["suggested_recipients"] = f.SuggestedRecipients
	summary["suggested_fix"] = f.SuggestedFix
	summary["suggested_fix_commit"] = f.SuggestedFixCommit
	summary["exploited_in_wild_evidence"] = f.ExploitedInWildEvidence
	summary["mitigation"] = f.Mitigation
	summary["mitigation_semgrep"] = f.MitigationSemgrep
	summary["minimized_reproducer"] = f.MinimizedReproducer
	var notes []db.FindingNote
	if err := s.DB.Where("finding_id = ?", f.ID).Order("created_at desc").Find(&notes).Error; err != nil {
		writeAPIError(w, http.StatusInternalServerError, "load finding notes")
		return
	}
	subsumedBy, err := db.SubsumingParent(s.DB, f, notes)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "load finding relations")
		return
	}
	if subsumedBy != 0 {
		summary["subsumed_by"] = subsumedBy
	}
	verification, err := db.LatestFindingVerification(s.DB, f.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "load finding verification")
		return
	}
	if verification != nil {
		summary["verification"] = findingVerificationResponse(verification)
	}
	attackPath, err := db.LatestFindingAttackPath(s.DB, f.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "load finding attack path")
		return
	}
	if attackPath != nil {
		summary["attack_path"] = findingAttackPathResponse(attackPath)
	}
	attempt, err := db.LatestRemediationAttempt(s.DB, f.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "load remediation attempt")
		return
	}
	if attempt != nil {
		validation, err := db.LatestRemediationValidation(s.DB, attempt.ID)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "load remediation validation")
			return
		}
		summary["remediation"] = remediationAttemptResponse(attempt, validation)
	}
	writeJSON(w, http.StatusOK, summary)
}

// findingSummaryColumns lists what findingSummary reads, leaving out the prose
// blobs it never emits. Keep in sync with findingSummary.
var findingSummaryColumns = []string{
	"id", "scan_id", "repository_id", "finding_id", "commit", "sinks", "title", "sub_path",
	"severity", "severity_caps", "severity_calibration_incomplete", "status", "cwe", "location", "vid", "affected", "reachability",
	"quality_tier", "rule", "anchor", "instance", "cve_id", "ghsa_id", "cvss_vector", "cvss_score", "cvss_v4_vector", "cvss_v4_score",
	"fix_version", "fix_commit", "resolution", "assignee", "missed_count",
	"exploited_in_wild",
	"dup_check", "novelty", "novelty_checked_commit", "novelty_checked_at",
	"production_viability",
}

func findingSummary(f db.Finding) map[string]any {
	return map[string]any{
		"id":                              f.ID,
		"scan_id":                         f.ScanID,
		"repository_id":                   f.RepositoryID,
		"finding_id":                      f.FindingID,
		"commit":                          f.Commit,
		"sinks":                           f.Sinks,
		"title":                           f.Title,
		"sub_path":                        f.SubPath,
		"severity":                        f.Severity,
		"severity_caps":                   f.SeverityCapList(),
		"severity_calibration_incomplete": f.SeverityCalibrationIncomplete,
		statusKey:                         string(f.Status),
		"cwe":                             f.CWE,
		"location":                        f.Location,
		"vid":                             f.VID,
		"affected":                        f.Affected,
		"reachability":                    f.Reachability,
		"quality_tier":                    f.QualityTier,
		"rule":                            f.Rule,
		"anchor":                          f.Anchor,
		"instance":                        f.Instance,
		"cve_id":                          f.CVEID,
		"ghsa_id":                         f.GHSAID,
		"cvss_vector":                     f.CVSSVector,
		"cvss_score":                      f.CVSSScore,
		"cvss_v4_vector":                  f.CVSSv4Vector,
		"cvss_v4_score":                   f.CVSSv4Score,
		"fix_version":                     f.FixVersion,
		"fix_commit":                      f.FixCommit,
		"resolution":                      string(f.Resolution),
		"assignee":                        f.Assignee,
		"exploited_in_wild":               f.ExploitedInWild,
		"missed_count":                    f.MissedCount,
		"dup_check":                       f.DupCheck,
		"novelty":                         string(f.Novelty),
		"novelty_checked_commit":          f.NoveltyCheckedCommit,
		"novelty_checked_at":              f.NoveltyCheckedAt,
		"production_viability":            f.ProductionViability,
	}
}
