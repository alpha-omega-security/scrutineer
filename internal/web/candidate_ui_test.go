package web

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

func seedCandidatePair(t *testing.T, s *Server) (baseline, candidate db.Scan) {
	t.Helper()
	repo := db.Repository{URL: "https://example.com/candidate-ui", Name: "candidate-ui"}
	if err := s.DB.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	baseline = createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillName: "security-deep-dive",
		Commit: strings.Repeat("a", 40), StagedThreatModelSHA256: "tm-baseline"})
	candidate = db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone,
		SkillName: "security-deep-dive", Ref: baseline.Commit, Commit: baseline.Commit,
		CandidateExperiment: "opus-trial", CandidateOfScanID: &baseline.ID,
		CandidateConfigSHA256: "cfg-sha", StagedThreatModelSHA256: "tm-candidate"}
	if err := s.DB.Create(&candidate).Error; err != nil {
		t.Fatal(err)
	}
	return baseline, candidate
}

// The scans list and the scan page mark a candidate and leave its production
// baseline unmarked.
func TestCandidateBadge(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	baseline, candidate := seedCandidatePair(t, s)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/scans"))
	list := w.Body.String()
	if row := scanRow(t, list, fmt.Sprintf(`<tr id="scan-%d"`, candidate.ID)); !strings.Contains(row, "Candidate") {
		t.Errorf("scans list row lacks the Candidate badge: %s", row)
	}
	if row := scanRow(t, list, fmt.Sprintf(`<tr id="scan-%d"`, baseline.ID)); strings.Contains(row, "Candidate") {
		t.Errorf("baseline row carries the Candidate badge: %s", row)
	}

	page := getRepoPagePath(t, s, fmt.Sprintf("/scans/%d", candidate.ID))
	for _, want := range []string{"Candidate", ">Experiment<", "opus-trial", "Baseline scan", fmt.Sprintf(`href="/scans/%d"`, baseline.ID)} {
		if !strings.Contains(page, want) {
			t.Errorf("candidate scan page lacks %q", want)
		}
	}
	page = getRepoPagePath(t, s, fmt.Sprintf("/scans/%d", baseline.ID))
	for _, unwanted := range []string{">Experiment<", "Baseline scan"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("baseline scan page renders %q", unwanted)
		}
	}
}

// The bulk retry button shows only when a failed production scan matches,
// since bulk retry skips candidates.
func TestScansRetryFailed_buttonIgnoresCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	baseline, candidate := seedCandidatePair(t, s)
	failed := map[string]any{"status": db.ScanFailed, "status_priority": db.StatusPriorityFor(db.ScanFailed)}
	if err := s.DB.Model(&db.Scan{}).Where("id = ?", candidate.ID).Updates(failed).Error; err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/scans?status=failed"))
	list := w.Body.String()
	if !strings.Contains(list, fmt.Sprintf(`<tr id="scan-%d"`, candidate.ID)) {
		t.Fatal("failed candidate missing from the failed list")
	}
	if strings.Contains(list, "Retry failed production scans") {
		t.Error("retry button shown when only a candidate failed")
	}

	if err := s.DB.Model(&db.Scan{}).Where("id = ?", baseline.ID).Updates(failed).Error; err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/scans?status=failed"))
	if !strings.Contains(w.Body.String(), "Retry failed production scans") {
		t.Error("retry button missing with a failed production scan")
	}
}

// The operator scans export carries the candidate columns, empty on a
// production row.
func TestExportScans_candidateKeys(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	baseline, candidate := seedCandidatePair(t, s)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/api/v1/scans"))
	rows := map[float64]map[string]any{}
	for _, row := range readJSONL(t, w.Body.String()) {
		rows[row["id"].(float64)] = row
	}

	got := rows[float64(candidate.ID)]
	for key, want := range map[string]any{
		"candidate_experiment":       "opus-trial",
		"candidate_of_scan_id":       float64(baseline.ID),
		"candidate_config_sha256":    "cfg-sha",
		"staged_threat_model_sha256": "tm-candidate",
	} {
		if got[key] != want {
			t.Errorf("candidate %s = %v, want %v", key, got[key], want)
		}
	}

	got = rows[float64(baseline.ID)]
	for key, want := range map[string]any{
		"candidate_experiment":       "",
		"candidate_of_scan_id":       nil,
		"candidate_config_sha256":    "",
		"staged_threat_model_sha256": "tm-baseline",
	} {
		if v, ok := got[key]; !ok || v != want {
			t.Errorf("baseline %s = %v (present %v), want %v", key, v, ok, want)
		}
	}
}
