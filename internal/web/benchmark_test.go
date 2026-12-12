package web

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"scrutineer/internal/db"
)

type benchmarkConfigFixture struct {
	claudeDone, claudeFailed, codexDone, candidate, running, metadata db.Scan
}

// seedBenchmarkConfigs builds two configurations on one benchmark repository:
// claude/m1 recovers one of two expected findings plus one unmatched finding
// and also failed once, codex/m2 recovers both and ran unpriced.
func seedBenchmarkConfigs(t *testing.T, s *Server) benchmarkConfigFixture {
	t.Helper()
	repo := db.Repository{URL: "https://example.com/bench-configs", Name: "bench-configs"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/b.go", CWE: "CWE-89"})
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	end := start.Add(90 * time.Second)
	scan := func(backend, model string, status db.ScanStatus, cost float64) db.Scan {
		sc := db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: status, Backend: backend, Model: model, Effort: "high", SkillsRepoSHA: "abc123456789", CostUSD: cost, InputTokens: 100, OutputTokens: 20, StartedAt: &start, FinishedAt: &end}
		s.DB.Create(&sc)
		return sc
	}
	var fx benchmarkConfigFixture
	fx.claudeDone = scan("claude", "m1", db.ScanDone, 1.5)
	fx.claudeFailed = scan("claude", "m1", db.ScanFailed, 0.5)
	fx.codexDone = scan("codex", "m2", db.ScanDone, 0)
	fx.running = scan("codex", "m2", db.ScanRunning, 0)
	baselineID := fx.claudeDone.ID
	fx.candidate = db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: "m1", Effort: "high", SkillsRepoSHA: "abc123456789", CandidateOfScanID: &baselineID, CandidateExperiment: "exp"}
	s.DB.Create(&fx.candidate)
	fx.metadata = db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: "metadata", Status: db.ScanDone, Backend: "claude", Model: "m3"}
	s.DB.Create(&fx.metadata)

	finding := func(scanID uint, cwe, loc, severity string) {
		s.DB.Create(&db.Finding{RepositoryID: repo.ID, ScanID: scanID, Title: cwe, Severity: severity, CWE: cwe, Location: loc})
	}
	finding(fx.claudeDone.ID, "CWE-79", "src/a.go:1", "High")
	finding(fx.claudeDone.ID, "CWE-22", "src/c.go:1", "Medium")
	finding(fx.claudeDone.ID, "CWE-200", "src/d.go:1", "Low")
	finding(fx.codexDone.ID, "CWE-79", "src/a.go:3", "High")
	finding(fx.codexDone.ID, "CWE-89", "src/b.go:4", "Critical")
	finding(fx.candidate.ID, "CWE-89", "src/b.go:4", "Critical")
	return fx
}

func benchmarkConfigs(t *testing.T, s *Server, skill, model, harness string) []benchmarkConfigRow {
	t.Helper()
	rows, _, err := loadBenchmarkConfigs(s.DB, skill, model, harness)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestLoadBenchmarkConfigsGroupsRunsPerConfiguration(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	fx := seedBenchmarkConfigs(t, s)

	rows := benchmarkConfigs(t, s, "", "", "")
	if len(rows) != 2 {
		t.Fatalf("configs = %+v, want claude/m1 and codex/m2", rows)
	}
	claude, codex := rows[0], rows[1]
	if claude.Skill != vulnScanSkillName || claude.Backend != "claude" || claude.Model != "m1" || claude.Effort != "high" || claude.SkillsSHA != "abc123456789" {
		t.Fatalf("first config = %+v", claude.benchmarkConfig)
	}
	if len(claude.Scans) != 2 || claude.Failed != 1 || claude.Repos != 1 {
		t.Fatalf("claude runs = %d failed = %d repos = %d", len(claude.Scans), claude.Failed, claude.Repos)
	}
	if claude.Expected != 2 || claude.Matched != 1 || claude.Missed != 1 || claude.Unmatched != 1 || claude.Recall != 0.5 {
		t.Fatalf("claude findings = expected %d matched %d missed %d unmatched %d recall %.2f", claude.Expected, claude.Matched, claude.Missed, claude.Unmatched, claude.Recall)
	}
	if !claude.Cost.OK || claude.Cost.Value != 2 || !claude.Seconds.OK || claude.Seconds.Value != 180 || claude.Tokens.Value != 240 {
		t.Fatalf("claude spend = cost %+v seconds %+v tokens %+v", claude.Cost, claude.Seconds, claude.Tokens)
	}
	if codex.Backend != "codex" || len(codex.Scans) != 1 || codex.Scans[0].ID != fx.codexDone.ID {
		t.Fatalf("codex config = %+v, want only the done run", codex)
	}
	if codex.Matched != 2 || codex.Missed != 0 || codex.Unmatched != 0 || codex.Recall != 1 {
		t.Fatalf("codex findings = %+v", codex)
	}
	if codex.Cost.OK || codex.Cost.Why != "unpriced run" {
		t.Fatalf("codex cost = %+v, want unavailable", codex.Cost)
	}
}

func TestLoadBenchmarkConfigsAppliesFilters(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	fx := seedBenchmarkConfigs(t, s)

	rows := benchmarkConfigs(t, s, "", "m2", "")
	if len(rows) != 1 || rows[0].Model != "m2" {
		t.Fatalf("model filter = %+v", rows)
	}
	rows = benchmarkConfigs(t, s, "metadata", "", "")
	if len(rows) != 1 || rows[0].Scans[0].ID != fx.metadata.ID {
		t.Fatalf("skill filter = %+v", rows)
	}
	if rows := benchmarkConfigs(t, s, "", "", "other-sha"); rows != nil {
		t.Fatalf("skills sha filter = %+v, want none", rows)
	}
}

func TestLoadBenchmarkConfigsSplitsSkills(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-skills", Name: "bench-skills"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	for _, skill := range []string{deepDiveSkillName, vulnScanSkillName} {
		s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: skill, Status: db.ScanDone, Backend: "claude", Model: "m1"})
	}

	rows := benchmarkConfigs(t, s, "", "", "")
	if len(rows) != 2 || rows[0].Skill != deepDiveSkillName || rows[1].Skill != vulnScanSkillName {
		t.Fatalf("configs = %+v, want one per skill", rows)
	}
}

func TestLoadBenchmarkConfigsWithoutExpectedFindings(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/no-bench", Name: "no-bench"}
	s.DB.Create(&repo)
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: "m1"})

	if rows := benchmarkConfigs(t, s, "", "", ""); rows != nil {
		t.Fatalf("configs = %+v, want none without expected findings", rows)
	}
}

func TestBenchmarkPageRendersConfigurations(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	fx := seedBenchmarkConfigs(t, s)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark?model=m2"))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, want := range []string{"codex", "unavailable: unpriced run", "1 scan</summary>", "/benchmark/comparison.csv?skill=&amp;model=m2&amp;harness="} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q:\n%s", want, body)
		}
	}
	if n := strings.Count(body, fmt.Sprintf(`href="/scans/%d"`, fx.codexDone.ID)); n != 2 {
		t.Fatalf("codex scan linked %d times, want once per table:\n%s", n, body)
	}
	if strings.Contains(body, fmt.Sprintf(`href="/scans/%d">`, fx.claudeFailed.ID)) {
		t.Fatalf("model filter left the claude runs on the page:\n%s", body)
	}
}

func TestBenchmarkComparisonCSV(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	fx := seedBenchmarkConfigs(t, s)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark/comparison.csv"))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("content type = %q", ct)
	}
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 || strings.Join(records[0], ",") != strings.Join(benchmarkConfigCSVHeader, ",") {
		t.Fatalf("records = %q", records)
	}
	claude := strings.Join(records[1], ",")
	wantClaude := fmt.Sprintf("vuln-scan,claude,m1,high,abc123456789,2,1,1,2,1,1,1,0.5000,2.0000,240,180,bench-configs@:1,false,,false,false,%d %d", fx.claudeFailed.ID, fx.claudeDone.ID)
	if claude != wantClaude {
		t.Fatalf("claude row = %s, want %s", claude, wantClaude)
	}
	codex := records[2]
	if codex[1] != "codex" || codex[13] != "" || codex[14] != "120" {
		t.Fatalf("codex row = %q, want an empty unpriced cost", codex)
	}
}

// seedRunnerConfigs gives one configuration a done run per backend version
// and runner digest pair, plus a failed run that recorded neither.
func seedRunnerConfigs(t *testing.T, s *Server, runners [][2]string) {
	t.Helper()
	repo := db.Repository{URL: "https://example.com/bench-runner", Name: "bench-runner"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	for _, r := range runners {
		s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", BackendVersion: r[0], Model: "m1", RunnerImageDigest: r[1]})
	}
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanFailed, Backend: "claude", Model: "m1"})
}

func TestLoadBenchmarkConfigsListsRunners(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedRunnerConfigs(t, s, [][2]string{{"2.1.335", "sha256:0123456789abcdef"}, {"", "sha256:0123456789abcdef"}, {"2.1.340", "sha256:fedcba9876543210"}})

	rows := benchmarkConfigs(t, s, "", "", "")
	want := []benchmarkRunner{{Version: "2.1.335", Digest: "sha256:0123456789abcdef", Runs: 2}, {Version: "2.1.340", Digest: "sha256:fedcba9876543210", Runs: 1}}
	if len(rows) != 1 || len(rows[0].Scans) != 4 || rows[0].Failed != 1 || !slices.Equal(rows[0].Runners, want) || !rows[0].RunnersDiffer {
		t.Fatalf("configs = %+v, want one row listing both runners", rows)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	body := w.Body.String()
	for _, want := range []string{"runners differ", "Some configurations ran on more than one runner image", `2.1.340 <code class="text-xs" title="sha256:fedcba9876543210">fedcba987654</code> 1 run`} {
		if w.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("status %d, body missing %q:\n%s", w.Code, want, body)
		}
	}

	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark/comparison.csv"))
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[1][18] != "2.1.335@sha256:0123456789abcdef:2 2.1.340@sha256:fedcba9876543210:1" || records[1][19] != "true" {
		t.Fatalf("records = %q, want the runners cells", records)
	}
}

func TestLoadBenchmarkConfigsSingleRunnerIsNotFlagged(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedRunnerConfigs(t, s, [][2]string{{"", "sha256:0123456789abcdef"}, {"2.1.335", "sha256:0123456789abcdef"}})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "1 runner</summary><div>2.1.335 <code") || strings.Contains(body, "runners differ") || strings.Contains(body, "Some configurations ran on more than one runner image") {
		t.Fatalf("status %d, want one unflagged runner labelled with the reported version:\n%s", w.Code, body)
	}
}

// Two versions on one digest are two runners, and a run without a version
// stays apart from both.
func TestLoadBenchmarkConfigsSplitsVersionsOnOneDigest(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedRunnerConfigs(t, s, [][2]string{{"2.1.335", "sha256:0123456789abcdef"}, {"2.1.340", "sha256:0123456789abcdef"}, {"", "sha256:0123456789abcdef"}})

	rows := benchmarkConfigs(t, s, "", "", "")
	want := []benchmarkRunner{{Digest: "sha256:0123456789abcdef", Runs: 1}, {Version: "2.1.335", Digest: "sha256:0123456789abcdef", Runs: 1}, {Version: "2.1.340", Digest: "sha256:0123456789abcdef", Runs: 1}}
	if len(rows) != 1 || !slices.Equal(rows[0].Runners, want) || !rows[0].RunnersDiffer {
		t.Fatalf("configs = %+v, want three runner rows on one digest", rows)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	body := w.Body.String()
	for _, want := range []string{"3 runners <span class=\"badge-outline\">runners differ</span>", "<div>unknown version <code", "<div>2.1.335 <code", "<div>2.1.340 <code"} {
		if w.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("status %d, body missing %q:\n%s", w.Code, want, body)
		}
	}
}

// A version read without a base image digest is still listed as its own runner.
func TestLoadBenchmarkConfigsListsVersionWithoutDigest(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedRunnerConfigs(t, s, [][2]string{{"2.1.335", "sha256:0123456789abcdef"}, {"2.1.340", ""}})

	rows := benchmarkConfigs(t, s, "", "", "")
	want := []benchmarkRunner{{Version: "2.1.335", Digest: "sha256:0123456789abcdef", Runs: 1}, {Version: "2.1.340", Runs: 1}}
	if len(rows) != 1 || !slices.Equal(rows[0].Runners, want) || !rows[0].RunnersDiffer {
		t.Fatalf("configs = %+v, want the digestless version listed beside the other runner", rows)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, "<div>2.1.340 1 run</div>") {
		t.Fatalf("status %d, body missing the digestless runner:\n%s", w.Code, body)
	}
}

// A rediscovery only adds an observation under the later scan, so each run is
// scored on its own observations, severity and locations included.
func TestLoadBenchmarkConfigsScoresRediscoveriesFromObservations(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-rediscovery", Name: "bench-rediscovery"}
	s.DB.Create(&repo)
	expected := []db.ExpectedFinding{
		{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"},
		{RepositoryID: repo.ID, File: "src/b.go", CWE: "CWE-79"},
	}
	s.DB.Create(&expected)
	scan := func(backend, model string) db.Scan {
		sc := db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: backend, Model: model}
		s.DB.Create(&sc)
		return sc
	}
	first, rediscovery, downgraded := scan("claude", "m1"), scan("codex", "m2"), scan("codex", "m3")
	xss := db.Finding{RepositoryID: repo.ID, ScanID: first.ID, Title: "xss", Severity: "High", CWE: "CWE-79", Location: "src/a.go:1"}
	traversal := db.Finding{RepositoryID: repo.ID, ScanID: first.ID, Title: "traversal", Severity: "Medium", CWE: "CWE-22", Location: "src/c.go:1"}
	s.DB.Create(&xss)
	s.DB.Create(&traversal)
	s.DB.Create(&[]db.FindingObservation{
		{FindingID: xss.ID, ScanID: first.ID, RepositoryID: repo.ID, Severity: "High", CWE: "CWE-79", Location: "src/a.go:1"},
		{FindingID: traversal.ID, ScanID: first.ID, RepositoryID: repo.ID, Severity: "Medium", CWE: "CWE-22", Location: "src/c.go:1"},
		{FindingID: xss.ID, ScanID: rediscovery.ID, RepositoryID: repo.ID, Severity: "High", CWE: "CWE-79", Location: "src/a.go:2", Evidence: `{"locations":"src/a.go:2\nsrc/b.go:5"}`},
		{FindingID: xss.ID, ScanID: downgraded.ID, RepositoryID: repo.ID, Severity: "Low", CWE: "CWE-79", Location: "src/a.go:2"},
	})

	rows := benchmarkConfigs(t, s, "", "", "")
	if len(rows) != 3 {
		t.Fatalf("configs = %+v, want three", rows)
	}
	claude, m2, m3 := rows[0], rows[1], rows[2]
	if claude.Matched != 1 || claude.Unmatched != 1 {
		t.Fatalf("first run matched %d unmatched %d, want 1 and 1", claude.Matched, claude.Unmatched)
	}
	if m2.Model != "m2" || m2.Matched != 2 || m2.Unmatched != 0 {
		t.Fatalf("rediscovery = model %s matched %d unmatched %d, want m2 with both expected recovered", m2.Model, m2.Matched, m2.Unmatched)
	}
	if m3.Model != "m3" || m3.Matched != 0 || m3.Unmatched != 0 {
		t.Fatalf("low severity rediscovery = model %s matched %d unmatched %d, want nothing counted", m3.Model, m3.Matched, m3.Unmatched)
	}
	if got := expectedMatchesForRows(s.DB, rediscovery.ID, expected); got.MatchedTotal != 2 {
		t.Fatalf("latest scan matches = %+v, want the rediscovery credited", got)
	}
}

func TestBenchmarkConfigWithoutDoneRunHasNoRecall(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-failed", Name: "bench-failed"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanFailed, Backend: "claude", Model: "m1"})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "unavailable: no done run") {
		t.Fatalf("status %d, want the recall shown as unavailable:\n%s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark/comparison.csv"))
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[1][12] != "" {
		t.Fatalf("records = %q, want an empty recall cell", records)
	}
}

func TestBenchmarkComparisonCSVGuardsFreeTextCells(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-formula", Name: "bench-formula"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: "=HYPERLINK(\"https://example.com\")"})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark/comparison.csv"))
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[1][2] != "'=HYPERLINK(\"https://example.com\")" {
		t.Fatalf("records = %q, want the model cell neutralised", records)
	}
}

func TestBenchmarkConfigsReportQueryErrors(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedBenchmarkConfigs(t, s)
	if err := s.DB.Migrator().DropTable(&db.FindingObservation{}); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/benchmark", "/benchmark/comparison.csv"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, localReq(http.MethodGet, path))
		if w.Code != http.StatusInternalServerError {
			t.Fatalf("%s status %d, want 500: %s", path, w.Code, w.Body)
		}
	}
}

// seedCommitConfigs gives each model one done run of the same repository on
// the commit named beside it, plus a failed m1 run that never reached a commit.
func seedCommitConfigs(t *testing.T, s *Server, commits map[string]string) {
	t.Helper()
	repo := db.Repository{URL: "https://example.com/bench-commits", Name: "bench-commits"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	for model, commit := range commits {
		s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: model, Commit: commit})
	}
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanFailed, Backend: "claude", Model: "m1"})
}

func TestLoadBenchmarkConfigsFlagsConfigurationsOnOtherCommits(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedCommitConfigs(t, s, map[string]string{"m1": "c1", "m2": "c1", "m3": "c2"})

	rows, _, err := loadBenchmarkConfigs(s.DB, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("configs = %+v", rows)
	}
	for _, row := range rows {
		want := row.Model == "m3"
		if row.InputsDiffer != want {
			t.Errorf("%s InputsDiffer = %v, want %v", row.Model, row.InputsDiffer, want)
		}
	}
	if got := rows[0].Inputs; len(got) != 1 || got[0].Repo != "bench-commits" || got[0].Commit != "c1" {
		t.Fatalf("m1 inputs = %+v, want only the done run's commit", got)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	body := w.Body.String()
	if w.Code != http.StatusOK || strings.Count(body, "inputs differ") != 1 || !strings.Contains(body, "Some configurations analysed other repository commits") {
		t.Fatalf("status %d, want one flagged row and the alert:\n%s", w.Code, body)
	}
}

func TestLoadBenchmarkConfigsSameCommitsAreNotFlagged(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedCommitConfigs(t, s, map[string]string{"m1": "c1", "m2": "c1"})

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "1 commit") {
		t.Fatalf("status %d, want the commits column:\n%s", w.Code, body)
	}
	if strings.Contains(body, "inputs differ") || strings.Contains(body, "Some configurations analysed other repository commits") {
		t.Fatalf("configurations on the same commit were flagged:\n%s", body)
	}
}

func TestLoadBenchmarkConfigsSkipsScopedRuns(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-scoped", Name: "bench-scoped"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	full := db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: deepDiveSkillName, Status: db.ScanDone, Backend: "claude", Model: "m1", RescanMode: db.ScanRescanModeFull}
	s.DB.Create(&full)
	for _, scoped := range []db.Scan{
		{SubPath: "pkg/api"},
		{FocusArea: `{"name":"auth"}`},
		{ExplorationMode: "random"},
		{RescanMode: db.ScanRescanModeDiff},
	} {
		scoped.RepositoryID, scoped.Kind, scoped.SkillName, scoped.Status, scoped.Backend, scoped.Model = repo.ID, "skill", deepDiveSkillName, db.ScanDone, "claude", "m1"
		s.DB.Create(&scoped)
	}

	rows, _, err := loadBenchmarkConfigs(s.DB, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || len(rows[0].Scans) != 1 || rows[0].Scans[0].ID != full.ID {
		t.Fatalf("configs = %+v, want only the full run", rows)
	}
}

func TestLoadBenchmarkConfigsKeepsSameNamedRepositoriesApart(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	var repos []db.Repository
	for _, url := range []string{"https://example.com/a/app", "https://example.com/b/app"} {
		repo := db.Repository{URL: url, Name: "app"}
		s.DB.Create(&repo)
		s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
		repos = append(repos, repo)
	}
	for _, repo := range repos {
		s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: "m1", Commit: "c1"})
	}
	s.DB.Create(&db.Scan{RepositoryID: repos[0].ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: "m2", Commit: "c1"})

	rows := benchmarkConfigs(t, s, "", "", "")
	if len(rows) != 2 || len(rows[0].Inputs) != 2 || len(rows[1].Inputs) != 1 {
		t.Fatalf("configs = %+v, want two inputs for m1 and one for m2", rows)
	}
	if !rows[1].InputsDiffer {
		t.Fatal("m2 scanned one of two same-named repositories and was not flagged")
	}
}

// A max-turns run can end done with an observation write that failed after its
// finding INSERT, so a finding without an observation still counts for its scan.
func TestScanFindingsKeepsFindingsWithoutObservation(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-partial", Name: "bench-partial"}
	s.DB.Create(&repo)
	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone}
	s.DB.Create(&scan)
	observed := db.Finding{RepositoryID: repo.ID, ScanID: scan.ID, Severity: "High", CWE: "CWE-79", Location: "src/a.go:1"}
	unobserved := db.Finding{RepositoryID: repo.ID, ScanID: scan.ID, Severity: "High", CWE: "CWE-89", Location: "src/b.go:1"}
	s.DB.Create(&observed)
	s.DB.Create(&unobserved)
	s.DB.Create(&db.FindingObservation{FindingID: observed.ID, ScanID: scan.ID, RepositoryID: repo.ID, Severity: "High", CWE: "CWE-79", Location: "src/a.go:1"})

	got, err := scanFindings(s.DB, []uint{scan.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(got[scan.ID]) != 2 {
		t.Fatalf("findings = %+v, want the observed and the unobserved one", got[scan.ID])
	}
}

// The observation of a streamed finding lands between the findings read and
// the observations read, so both reads return it.
func TestScanFindingsCountsAFindingStreamedBetweenReadsOnce(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-stream", Name: "bench-stream"}
	s.DB.Create(&repo)
	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanRunning}
	s.DB.Create(&scan)
	f := db.Finding{RepositoryID: repo.ID, ScanID: scan.ID, Severity: "High", CWE: "CWE-79", Location: "src/a.go:1"}
	s.DB.Create(&f)

	const callback = "test:observe_between_reads"
	inserted := false
	if err := s.DB.Callback().Query().After("gorm:query").Register(callback, func(tx *gorm.DB) {
		if inserted || tx.Statement.Table != "findings" {
			return
		}
		inserted = true
		tx.Session(&gorm.Session{NewDB: true}).Create(&db.FindingObservation{FindingID: f.ID, ScanID: scan.ID, RepositoryID: repo.ID, Severity: "High", CWE: "CWE-79", Location: "src/a.go:1"})
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.DB.Callback().Query().Remove(callback) }()

	got, err := scanFindings(s.DB, []uint{scan.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !inserted || len(got[scan.ID]) != 1 {
		t.Fatalf("inserted %v, findings = %+v, want the streamed finding once", inserted, got[scan.ID])
	}
}

// A rediscovery rewrote the row's locations, so the scan that created it and
// recorded no observation is scored on the primary location only.
func TestScanFindingsIgnoresLocationsRewrittenByALaterScan(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := db.Repository{URL: "https://example.com/bench-rewritten", Name: "bench-rewritten"}
	s.DB.Create(&repo)
	first := db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone}
	later := db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone}
	s.DB.Create(&first)
	s.DB.Create(&later)
	own := db.Finding{RepositoryID: repo.ID, ScanID: first.ID, LastSeenScanID: first.ID, Severity: "High", CWE: "CWE-79", Location: "src/a.go:1", Locations: "src/a.go:1\nsrc/b.go:2"}
	rewritten := db.Finding{RepositoryID: repo.ID, ScanID: first.ID, LastSeenScanID: later.ID, Severity: "High", CWE: "CWE-89", Location: "src/d.go:1", Locations: "src/d.go:1\nsrc/c.go:2"}
	s.DB.Create(&own)
	s.DB.Create(&rewritten)

	got, err := scanFindings(s.DB, []uint{first.ID})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[uint]db.Finding{}
	for _, f := range got[first.ID] {
		byID[f.ID] = f
	}
	if byID[own.ID].Locations != own.Locations {
		t.Fatalf("own row locations = %q, want them kept", byID[own.ID].Locations)
	}
	if byID[rewritten.ID].Locations != "" || byID[rewritten.ID].Location != "src/d.go:1" {
		t.Fatalf("rewritten row = %+v, want the primary location only", byID[rewritten.ID])
	}
}

// seedRunConfigs gives each model one done run on commit c1 per repository
// named beside it, out of two benchmark repositories a and b.
func seedRunConfigs(t *testing.T, s *Server, runs map[string][]string) {
	t.Helper()
	repos := map[string]uint{}
	for _, name := range []string{"a", "b"} {
		repo := db.Repository{URL: "https://example.com/bench-runs/" + name, Name: name}
		s.DB.Create(&repo)
		s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
		repos[name] = repo.ID
	}
	for model, names := range runs {
		for _, name := range names {
			s.DB.Create(&db.Scan{RepositoryID: repos[name], Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: model, Commit: "c1"})
		}
	}
}

func TestLoadBenchmarkConfigsFlagsDifferentRunCounts(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedRunConfigs(t, s, map[string][]string{"m1": {"a", "b"}, "m2": {"a", "b"}, "m3": {"a", "a", "a", "b"}})

	rows := benchmarkConfigs(t, s, "", "", "")
	if len(rows) != 3 {
		t.Fatalf("configs = %+v", rows)
	}
	for _, row := range rows {
		if want := row.Model == "m3"; row.InputsDiffer != want {
			t.Errorf("%s InputsDiffer = %v, want %v", row.Model, row.InputsDiffer, want)
		}
	}
	if got := rows[2].Inputs; len(got) != 2 || got[0].Repo != "a" || got[0].Runs != 3 || got[1].Repo != "b" || got[1].Runs != 1 {
		t.Fatalf("m3 inputs = %+v, want a three times and b once", got)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark/comparison.csv"))
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 4 || records[3][2] != "m3" || records[3][16] != "a@c1:3 b@c1:1" || records[3][17] != "true" {
		t.Fatalf("records = %q, want m3 with its run counts and flagged", records)
	}

	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark?model=m3"))
	if body := w.Body.String(); !strings.Contains(body, "</code> 3 runs</div>") || !strings.Contains(body, "</code> 1 run</div>") {
		t.Fatalf("commits column missing the run counts:\n%s", body)
	}
}

func TestLoadBenchmarkConfigsSameRunCountsAreNotFlagged(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedRunConfigs(t, s, map[string][]string{"m1": {"a", "a", "b", "b"}, "m2": {"a", "a", "b", "b"}})

	for _, row := range benchmarkConfigs(t, s, "", "", "") {
		if row.InputsDiffer || len(row.Inputs) != 2 || row.Inputs[0].Runs != 2 {
			t.Fatalf("%s inputs = %+v differ = %v, want a and b twice each and not flagged", row.Model, row.Inputs, row.InputsDiffer)
		}
	}
}

// seedBenchmarkScans creates n done runs of one configuration on a benchmark
// repository.
func seedBenchmarkScans(t *testing.T, s *Server, n int) []db.Scan {
	t.Helper()
	repo := db.Repository{URL: "https://example.com/bench-cap", Name: "bench-cap"}
	s.DB.Create(&repo)
	s.DB.Create(&db.ExpectedFinding{RepositoryID: repo.ID, File: "src/a.go", CWE: "CWE-79"})
	scans := make([]db.Scan, n)
	for i := range scans {
		scans[i] = db.Scan{RepositoryID: repo.ID, Kind: "skill", SkillName: vulnScanSkillName, Status: db.ScanDone, Backend: "claude", Model: "m1"}
	}
	if err := s.DB.CreateInBatches(scans, 100).Error; err != nil {
		t.Fatal(err)
	}
	return scans
}

func TestLoadBenchmarkConfigsReportsTruncation(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seeded := seedBenchmarkScans(t, s, benchmarkConfigScanCap+1)

	rows, truncated, err := loadBenchmarkConfigs(s.DB, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("configs = %+v, want one", rows)
	}
	scans := rows[0].Scans
	if !truncated || len(scans) != benchmarkConfigScanCap {
		t.Fatalf("truncated = %v scans = %d, want %d scans and truncated", truncated, len(scans), benchmarkConfigScanCap)
	}
	if scans[0].ID != seeded[len(seeded)-1].ID || scans[len(scans)-1].ID != seeded[1].ID {
		t.Fatalf("kept scans #%d to #%d, want the latest %d", scans[0].ID, scans[len(scans)-1].ID, benchmarkConfigScanCap)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	if body := w.Body.String(); !strings.Contains(body, "scans match these filters, so older configurations") {
		t.Fatalf("page missing the truncation alert:\n%s", body)
	}
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark/comparison.csv"))
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[1][20] != "true" {
		t.Fatalf("records = %q, want the row marked truncated", records)
	}
}

func TestLoadBenchmarkConfigsAtCapIsNotTruncated(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	seedBenchmarkScans(t, s, benchmarkConfigScanCap)

	_, truncated, err := loadBenchmarkConfigs(s.DB, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Fatal("exactly benchmarkConfigScanCap scans reported as truncated")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodGet, "/benchmark"))
	if body := w.Body.String(); w.Code != http.StatusOK || strings.Contains(body, "scans match these filters, so older configurations") {
		t.Fatalf("status %d, page shows the truncation alert:\n%s", w.Code, body)
	}
}
