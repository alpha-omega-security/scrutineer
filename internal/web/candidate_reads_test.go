package web

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

// createCandidateOf inserts a candidate trialling base, newer than every row
// seeded before it.
func createCandidateOf(t *testing.T, s *Server, base db.Scan, status db.ScanStatus) db.Scan {
	t.Helper()
	candidate := db.Scan{RepositoryID: base.RepositoryID, Kind: worker.JobSkill, Status: status,
		SkillID: base.SkillID, SkillName: base.SkillName, SubPath: base.SubPath, FocusArea: base.FocusArea,
		Ref: base.Commit, Commit: base.Commit, Model: base.Model, CandidateExperiment: candidateTestName,
		CandidateOfScanID: &base.ID, CandidateConfigSHA256: "sha"}
	if err := s.DB.Create(&candidate).Error; err != nil {
		t.Fatal(err)
	}
	return candidate
}

func createDoneScan(t *testing.T, s *Server, scan db.Scan) db.Scan {
	t.Helper()
	scan.Kind = worker.JobSkill
	scan.Status = db.ScanDone
	if err := s.DB.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	return scan
}

func TestScheduleTick_ignoresCandidates(t *testing.T) {
	const oldCommit, head = "abc123", "def456"
	t.Run("in flight", func(t *testing.T) {
		s, _, done := scheduleTestServer(t, oldCommit, nil)
		defer done()
		repo := scheduledRepo(t, s, "daily", time.Now().Add(-time.Minute))
		baseline := createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillName: deepDiveSkillName, Commit: oldCommit})
		createCandidateOf(t, s, baseline, db.ScanQueued)

		s.scheduleTick(context.Background(), time.Now())

		if skip := lastSkip(t, s, repo.ID); !strings.Contains(skip.Error, "no new commits") {
			t.Errorf("skip reason = %q, want the queued candidate ignored and no new commits", skip.Error)
		}
	})
	t.Run("last done", func(t *testing.T) {
		s, _, done := scheduleTestServer(t, head, nil)
		defer done()
		repo := scheduledRepo(t, s, "daily", time.Now().Add(-time.Minute))
		baseline := createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillName: deepDiveSkillName, Commit: oldCommit})
		createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillName: deepDiveSkillName, Commit: head})
		createCandidateOf(t, s, baseline, db.ScanDone)

		s.scheduleTick(context.Background(), time.Now())

		if skip := lastSkip(t, s, repo.ID); !strings.Contains(skip.Error, "no new commits since "+head) {
			t.Errorf("skip reason = %q, want the newest production scan at %s as the last done", skip.Error, head)
		}
	})
}

func TestRepoScanAll_ignoresCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://github.com/foo/bar", Name: "bar"}
	s.DB.Create(&repo)
	deepDive := db.Skill{Name: deepDiveSkillName, Body: "b", OutputFile: "r.json",
		OutputKind: "findings", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&deepDive)
	for _, p := range []string{"trialled", "busy"} {
		s.DB.Create(&db.Subproject{RepositoryID: repo.ID, Path: p, Name: p})
	}
	baseline := createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillID: &deepDive.ID,
		SkillName: deepDiveSkillName, SubPath: "trialled", Commit: candidateTestCommit})
	createCandidateOf(t, s, baseline, db.ScanRunning)
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanRunning,
		SkillName: deepDiveSkillName, SkillID: &deepDive.ID, SubPath: "busy"})

	req := httptest.NewRequest("POST", fmt.Sprintf("/repositories/%d/scan-all", repo.ID), nil)
	asOperator(req)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)

	var queued []db.Scan
	s.DB.Where("status = ?", db.ScanQueued).Find(&queued)
	if len(queued) != 1 || queued[0].SubPath != "trialled" || queued[0].IsCandidate() {
		t.Fatalf("queued = %+v, want one production scan of the subproject only a candidate is running on", queued)
	}
	if f := flashFrom(t, w); !strings.Contains(f.Title, "1 queued") || !strings.Contains(f.Title, "1 already running") {
		t.Errorf("flash = %q, want 1 queued / 1 already running", f.Title)
	}
}

func TestLoadRepoLatestScans_ignoresCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	f.createCandidate(t, s, db.ScanDone, f.exp.ConfigSHA256, nil)

	got := loadRepoLatestScans(s.DB, f.repo.ID)
	if len(got) != 1 || got[0].ID != f.baseline.ID {
		t.Fatalf("latest scans = %+v, want the baseline %d alone", got, f.baseline.ID)
	}

	retry := createDoneScan(t, s, db.Scan{RepositoryID: f.repo.ID, SkillID: &f.skill.ID, SkillName: f.skill.Name,
		SubPath: f.baseline.SubPath, FocusArea: f.baseline.FocusArea})
	if got := loadRepoLatestScans(s.DB, f.repo.ID); len(got) != 1 || got[0].ID != retry.ID {
		t.Errorf("latest scans = %+v, want a newer production scan %d to replace the baseline", got, retry.ID)
	}
}

func TestLatestBenchmarkScan_ignoresCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench", Name: "bench"}
	s.DB.Create(&repo)
	baseline := createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillName: deepDiveSkillName,
		Model: "m", Commit: candidateTestCommit})
	createCandidateOf(t, s, baseline, db.ScanDone)

	if got := latestBenchmarkScan(s.DB, repo.ID, deepDiveSkillName, "m", ""); got == nil || got.ID != baseline.ID {
		t.Fatalf("benchmark scan = %+v, want the baseline %d", got, baseline.ID)
	}
	if got := latestBenchmarkScan(s.DB, repo.ID, deepDiveSkillName, "other", ""); got != nil {
		t.Errorf("benchmark scan for another model = %+v, want none", got)
	}
}

func TestRepoReport_ignoresCandidateDeepDive(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/report", Name: "report"}
	s.DB.Create(&repo)
	inventory := func(location string) string {
		return `{"repository":"r","commit":"c","spec_version":10,"model":"t","date":"2026-06-01","languages":["Go"],
			"inventory":[{"id":"S1","class":"Command execution","location":"` + location + `","consumes":"a","primitive":"exec"}],
			"ruled_out":[],"findings":[]}`
	}
	baseline := createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillName: deepDiveSkillName,
		Commit: candidateTestCommit, Report: inventory("baseline.go:1")})
	finding := db.Finding{ScanID: baseline.ID, RepositoryID: repo.ID, Commit: baseline.Commit, FindingID: "F1",
		Title: "Command injection", Severity: "High", Status: db.FindingReady, Sinks: "S1", Location: "baseline.go:1"}
	s.DB.Create(&finding)
	candidate := createCandidateOf(t, s, baseline, db.ScanDone)
	if err := s.DB.Model(&db.Scan{}).Where("id = ?", candidate.ID).Update("report", inventory("candidate.go:9")).Error; err != nil {
		t.Fatal(err)
	}

	body := renderRepoReport(s.DB, &repo, audienceUpstream)
	if !strings.Contains(body, fmt.Sprintf("From scan #%d ", baseline.ID)) || strings.Contains(body, "candidate.go:9") {
		t.Errorf("report should render the baseline %d, not candidate %d:\n%s", baseline.ID, candidate.ID, body)
	}
	if !strings.Contains(body, fmt.Sprintf("→ Finding #%d", finding.ID)) {
		t.Errorf("baseline sink S1 lost its finding #%d:\n%s", finding.ID, body)
	}

	newer := createDoneScan(t, s, db.Scan{RepositoryID: repo.ID, SkillName: deepDiveSkillName,
		Commit: candidateTestCommit, Report: inventory("newer.go:3")})
	if body := renderRepoReport(s.DB, &repo, audienceUpstream); !strings.Contains(body, fmt.Sprintf("From scan #%d ", newer.ID)) {
		t.Errorf("a newer production deep dive %d should replace the baseline:\n%s", newer.ID, body)
	}
}

// The repository list's Status column and status sort rank production scans
// only.
func TestRepositoryStatus_ignoresCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	trialled := db.Repository{URL: "https://example.com/trialled", Name: "trialled"}
	queued := db.Repository{URL: "https://example.com/queued", Name: "queued"}
	s.DB.Create(&trialled)
	s.DB.Create(&queued)
	baseline := createDoneScan(t, s, db.Scan{RepositoryID: trialled.ID, SkillName: deepDiveSkillName,
		StatusPriority: db.StatusPriorityFor(db.ScanDone), Commit: candidateTestCommit})
	candidate := createCandidateOf(t, s, baseline, db.ScanRunning)
	if err := s.DB.Model(&db.Scan{}).Where("id = ?", candidate.ID).
		UpdateColumn("status_priority", db.StatusPriorityFor(db.ScanRunning)).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&db.Scan{RepositoryID: queued.ID, Kind: worker.JobSkill, Status: db.ScanQueued,
		StatusPriority: db.StatusPriorityFor(db.ScanQueued), SkillName: deepDiveSkillName}).Error; err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/?sort=status"))
	if w.Code != 200 {
		t.Fatalf("repository list status %d", w.Code)
	}
	body := w.Body.String()
	assertOrder(t, body, fmt.Sprintf(`id="repo-%d"`, queued.ID), fmt.Sprintf(`id="repo-%d"`, trialled.ID))
	if row := scanRow(t, body, fmt.Sprintf(`id="repo-%d"`, trialled.ID)); !strings.Contains(row, "complete") || strings.Contains(row, "running") {
		t.Errorf("trialled row status should be the baseline's complete, not the candidate's running: %s", row)
	}
	if row := scanRow(t, body, fmt.Sprintf(`id="repo-%d"`, queued.ID)); !strings.Contains(row, "queued") {
		t.Errorf("queued row lost its production queued status: %s", row)
	}
}

func TestRepositoryLastScan_ignoresCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	trialled := db.Repository{URL: "https://example.com/trialled", Name: "trialled"}
	other := db.Repository{URL: "https://example.com/other", Name: "other"}
	s.DB.Create(&trialled)
	s.DB.Create(&other)
	baselineAt := time.Date(2026, 1, 2, 10, 30, 0, 0, time.UTC)
	baseline := createDoneScan(t, s, db.Scan{RepositoryID: trialled.ID, SkillName: deepDiveSkillName,
		Ref: "feature-x", Commit: candidateTestCommit, CreatedAt: baselineAt})
	createDoneScan(t, s, db.Scan{RepositoryID: other.ID, SkillName: deepDiveSkillName})
	candidate := createCandidateOf(t, s, baseline, db.ScanDone)
	if err := s.DB.Model(&db.Scan{}).Where("id = ?", candidate.ID).
		UpdateColumn("created_at", time.Date(2026, 3, 4, 11, 45, 0, 0, time.UTC)).Error; err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/?sort=scanned"))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("repository list status %d", w.Code)
	}
	assertOrder(t, body, "/repositories/"+fmt.Sprint(other.ID)+`"`, "/repositories/"+fmt.Sprint(trialled.ID)+`"`)
	if !strings.Contains(body, "2026-01-02 10:30") || strings.Contains(body, "2026-03-04 11:45") {
		t.Errorf("last scan column should show the baseline's 2026-01-02 10:30, not the candidate's 2026-03-04 11:45")
	}
	if !strings.Contains(body, "feature-x") || strings.Contains(body, candidateTestCommit) {
		t.Errorf("branch badges should list feature-x and not the candidate's pinned SHA %s", candidateTestCommit)
	}

	stats, err := loadPriorityScanStats(s.DB)
	if err != nil {
		t.Fatal(err)
	}
	if got := stats[trialled.ID].LastScanID; got != baseline.ID {
		t.Errorf("priority last scan = %d, want the baseline %d", got, baseline.ID)
	}

	r := httptest.NewRequest("GET", "/api/v1/repositories", nil)
	asOperator(r)
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("repository export status %d", w.Code)
	}
	for _, row := range readJSONL(t, w.Body.String()) {
		if row["id"] != float64(trialled.ID) {
			continue
		}
		last, _ := row["last_scan"].(map[string]any)
		if last["id"] != float64(baseline.ID) {
			t.Errorf("exported last_scan = %#v, want the baseline %d", last, baseline.ID)
		}
	}
}
