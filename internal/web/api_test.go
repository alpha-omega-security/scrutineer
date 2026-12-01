package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

// seedRunningScan creates a repo + running scan with an API token so API
// calls made with that token are authorised.
func seedRunningScan(t *testing.T, s *Server) (db.Repository, db.Scan) {
	t.Helper()
	repo := db.Repository{URL: "https://example.com/x", Name: "x"}
	s.DB.Create(&repo)
	scan := db.Scan{
		RepositoryID: repo.ID,
		Kind:         worker.JobSkill,
		Status:       db.ScanRunning,
		Model:        "fake",
		APIToken:     "tok-" + strconv.FormatUint(uint64(repo.ID), 10),
		StartedAt:    new(time.Now()),
	}
	s.DB.Create(&scan)
	return repo, scan
}

func runSkillAPIJSON(t *testing.T, s *Server, repo db.Repository, scan db.Scan, skillName, body string) *httptest.ResponseRecorder {
	t.Helper()
	path := "/api/repositories/" + strconv.FormatUint(uint64(repo.ID), 10) + "/skills/" + skillName + "/run"
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestAPIListCNAs(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	_, scan := seedRunningScan(t, s)

	s.DB.Create(&db.CNA{ShortName: "apache", Organization: "Apache Software Foundation",
		Scope: "All Apache Software Foundation projects", Email: "security@apache.org"})
	s.DB.Create(&db.CNA{ShortName: "curl", Organization: "curl", Scope: "curl and libcurl"})

	get := func(q string) []map[string]any {
		r := httptest.NewRequest("GET", "/api/cnas"+q, nil)
		asOperator(r)
		r.Header.Set("Authorization", "Bearer "+scan.APIToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
		var rows []map[string]any
		_ = json.NewDecoder(w.Body).Decode(&rows)
		return rows
	}

	all := get("")
	if len(all) != 2 {
		t.Fatalf("len = %d, want 2", len(all))
	}
	if all[0]["short_name"] != "apache" || all[0]["email"] != "security@apache.org" {
		t.Errorf("first row = %+v", all[0])
	}

	filtered := get("?q=libcurl")
	if len(filtered) != 1 || filtered[0]["short_name"] != "curl" {
		t.Errorf("scope filter: %+v", filtered)
	}
}

func TestAPIRejectsMissingBearer(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	r := httptest.NewRequest("GET", "/api/repositories/1", nil)
	asOperator(r)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("status %d, want 401. body=%s", w.Code, w.Body)
	}
}

func TestAPIRejectsCrossRepoAccess(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	_, scan := seedRunningScan(t, s)

	// Second repo; the token from scan (on repo #1) must not read it.
	other := db.Repository{URL: "https://example.com/y", Name: "y"}
	s.DB.Create(&other)

	r := httptest.NewRequest("GET", "/api/repositories/"+strconv.FormatUint(uint64(other.ID), 10), nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("status %d, want 403. body=%s", w.Code, w.Body)
	}
}

func TestAPIGetRepository_includesPostureFields(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	s.DB.Model(&repo).Updates(map[string]any{
		"posture":         "partial",
		"posture_summary": "SECURITY.md present, PVR disabled",
		"baseline_level":  2,
		"health":          db.RepositoryHealthZombie,
	})

	r := httptest.NewRequest("GET", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10), nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d, want 200. body=%s", w.Code, w.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["posture"] != "partial" {
		t.Errorf("posture = %v, want partial", body["posture"])
	}
	if body["posture_summary"] != "SECURITY.md present, PVR disabled" {
		t.Errorf("posture_summary = %v", body["posture_summary"])
	}
	if body["baseline_level"] != float64(2) {
		t.Errorf("baseline_level = %v, want 2", body["baseline_level"])
	}
	if body["health"] != "zombie" {
		t.Errorf("health = %v, want zombie", body["health"])
	}
}

func TestAPIListsTypedReads(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	// Seed one row in each typed table.
	s.DB.Create(&db.Package{RepositoryID: repo.ID, Name: "foo", Ecosystem: "rubygems", PURL: "pkg:gem/foo"})
	s.DB.Create(&db.PackageAlternative{RepositoryID: repo.ID, PURL: "pkg:gem/bar", Kind: db.PackageAlternativeEquivalent})
	s.DB.Create(&db.Dependent{RepositoryID: repo.ID, Name: "bar", Ecosystem: "rubygems"})
	s.DB.Create(&db.Advisory{RepositoryID: repo.ID, UUID: "u1", Severity: "HIGH", CVSSScore: 7.5})
	s.DB.Create(&db.Dependency{RepositoryID: repo.ID, Name: "dep", Ecosystem: "rubygems", ManifestPath: "Gemfile"})
	m := db.Maintainer{Login: "alice"}
	s.DB.Create(&m)
	if err := s.DB.Model(&repo).Association("Maintainers").Append(&m); err != nil {
		t.Fatal(err)
	}

	cases := map[string]int{
		"/api/repositories/%d/packages":     1,
		"/api/repositories/%d/alternatives": 1,
		"/api/repositories/%d/dependents":   1,
		"/api/repositories/%d/advisories":   1,
		"/api/repositories/%d/dependencies": 1,
		"/api/repositories/%d/maintainers":  1,
	}
	for path, want := range cases {
		r := httptest.NewRequest("GET", replaceID(path, repo.ID), nil)
		asOperator(r)
		r.Header.Set("Authorization", "Bearer "+scan.APIToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Errorf("%s status %d: %s", path, w.Code, w.Body)
			continue
		}
		var got []map[string]any
		if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
			t.Errorf("%s decode: %v", path, err)
			continue
		}
		if len(got) != want {
			t.Errorf("%s len=%d want=%d", path, len(got), want)
		}
	}
}

func TestAPIListPackages_subPathAttribution(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)
	sub := db.Subproject{RepositoryID: repo.ID, Path: "activesupport", Name: "activesupport"}
	s.DB.Create(&sub)
	s.DB.Create(&db.Package{RepositoryID: repo.ID, Name: "activesupport", Ecosystem: "rubygems", SubprojectID: &sub.ID})
	s.DB.Create(&db.Package{RepositoryID: repo.ID, Name: "railties", Ecosystem: "rubygems"}) // repo-level, unlinked

	r := httptest.NewRequest("GET", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10)+"/packages", nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var got []map[string]any
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	subByName := map[string]any{}
	for _, p := range got {
		subByName[p["name"].(string)] = p["sub_path"]
	}
	if subByName["activesupport"] != "activesupport" {
		t.Errorf("activesupport package sub_path = %v, want activesupport", subByName["activesupport"])
	}
	if v := subByName["railties"]; v != nil && v != "" {
		t.Errorf("repo-level package should have no sub_path, got %v", v)
	}
}

func TestAPIPatchRepositoryFork(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	r := httptest.NewRequest("PATCH", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10),
		strings.NewReader(`{"fork":"fork-central/x"}`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var got db.Repository
	s.DB.First(&got, repo.ID)
	if got.Fork != "fork-central/x" {
		t.Errorf("Fork = %q, want fork-central/x", got.Fork)
	}

	r = httptest.NewRequest("GET", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10), nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var body map[string]any
	_ = json.NewDecoder(w.Body).Decode(&body)
	if body["fork"] != "fork-central/x" {
		t.Errorf("GET fork = %v", body["fork"])
	}
}

func TestAPIPatchRepositoryRejectsOtherRepo(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	_, scan := seedRunningScan(t, s)
	other := db.Repository{URL: "https://example.com/y", Name: "y"}
	s.DB.Create(&other)

	r := httptest.NewRequest("PATCH", "/api/repositories/"+strconv.FormatUint(uint64(other.ID), 10),
		strings.NewReader(`{"fork":"fork-central/y"}`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("status %d, want 403", w.Code)
	}
}

func TestAPIPatchRepositoryRejectsEmptyBody(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	r := httptest.NewRequest("PATCH", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10),
		strings.NewReader(`{}`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 422 {
		t.Fatalf("status %d, want 422", w.Code)
	}
}

func TestAPIPatchRepositoryRejectsInvalidJSON(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	r := httptest.NewRequest("PATCH", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10),
		strings.NewReader(`not json`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", w.Code)
	}
	var body map[string]string
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if body[errorKey] != "body must be JSON" {
		t.Fatalf("error = %q, want body must be JSON", body[errorKey])
	}
}

func TestAPIFindingReadsAndFilters(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)
	get := func(q string) []map[string]any {
		r := httptest.NewRequest("GET", fmt.Sprintf("/api/repositories/%d/findings%s", repo.ID, q), nil)
		asOperator(r)
		r.Header.Set("Authorization", "Bearer "+scan.APIToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: status %d: %s", q, w.Code, w.Body.String())
		}
		var rows []map[string]any
		if err := json.NewDecoder(w.Body).Decode(&rows); err != nil {
			t.Fatalf("%s: decode response: %v: %s", q, err, w.Body.String())
		}
		return rows
	}

	// Simulate a prior deep-dive scan with a couple of findings attached.
	prior := db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "security-deep-dive", ScanGroup: "grp1"}
	s.DB.Create(&prior)
	s.DB.Create(&db.Finding{ScanID: prior.ID, RepositoryID: repo.ID, FindingID: "F1", Title: "a", Severity: "High", Status: db.FindingNew, Location: "a.go:1", Commit: "abc123", SubPath: "services/api", Trace: "trace a", SuggestedRecipients: "@owner (CODEOWNERS: a.go)"})
	s.DB.Create(&db.Finding{ScanID: prior.ID, RepositoryID: repo.ID, FindingID: "F2", Title: "b", Severity: "Low", Status: db.FindingFixed, Location: "b.go:1", Trace: "trace b"})

	// Another scan on same repo with different skill and scan_group
	otherScan := db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "vuln-scan", ScanGroup: "grp2"}
	s.DB.Create(&otherScan)
	s.DB.Create(&db.Finding{ScanID: otherScan.ID, RepositoryID: repo.ID, FindingID: "F3", Title: "c", Severity: "High", Status: db.FindingNew, Location: "c.go:1", Trace: "trace c"})

	// Finding on a different repository
	otherRepo := db.Repository{URL: "https://example.com/other", Name: "other"}
	s.DB.Create(&otherRepo)
	otherRepoScan := db.Scan{RepositoryID: otherRepo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "security-deep-dive"}
	s.DB.Create(&otherRepoScan)
	s.DB.Create(&db.Finding{ScanID: otherRepoScan.ID, RepositoryID: otherRepo.ID, FindingID: "F4", Title: "d", Severity: "High", Location: "d.go:1"})

	// Unfiltered list (should return all 3 findings for repo, omitting otherRepo finding)
	findings := get("")
	if len(findings) != 3 {
		t.Fatalf("findings len=%d want=3", len(findings))
	}

	// Skill filter
	findings = get("?skill=vuln-scan")
	if len(findings) != 1 || findings[0]["finding_id"] != "F3" {
		t.Errorf("skill filter: %+v", findings)
	}

	// Scan group filter
	findings = get("?scan_group=grp1")
	if len(findings) != 2 {
		t.Errorf("scan_group filter: %+v", findings)
	}

	// Severity filter on direct query path
	findings = get("?severity=Low")
	if len(findings) != 1 || findings[0]["severity"] != "Low" {
		t.Errorf("severity filter: %+v", findings)
	}

	// Severity and skill filter composed
	findings = get("?skill=security-deep-dive&severity=High")
	if len(findings) != 1 || findings[0]["finding_id"] != "F1" {
		t.Errorf("skill and severity filter composed: %+v", findings)
	}

	// Status filter on direct query path
	findings = get("?status=fixed")
	if len(findings) != 1 || findings[0]["finding_id"] != "F2" {
		t.Errorf("status filter: %+v", findings)
	}

	// Get one finding; should include trace prose.
	findings = get("?severity=High")
	var fid any
	for _, f := range findings {
		if f["finding_id"] == "F1" {
			fid = f["id"]
			break
		}
	}
	if fid == nil {
		t.Fatalf("severity=High response did not include F1: %+v", findings)
	}
	findingID := uint(fid.(float64))
	score := 0.8
	s.DB.Create(&db.FindingVerification{
		FindingID: findingID, ScanID: scan.ID, Status: "inconclusive", Score: &score,
		Report: `{"status":"inconclusive","notes":"flaky"}`,
	})
	s.DB.Model(&db.Finding{}).Where("id = ?", findingID).
		Update("production_viability", db.ProductionViabilityNonViable)
	s.DB.Create(&db.FindingAttackPath{
		FindingID: findingID, ScanID: scan.ID,
		ProductionViability: db.ProductionViabilityNonViable,
		Report:              criticReportFixture,
	})
	r := httptest.NewRequest("GET", "/api/findings/"+toString(fid), nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("get finding status %d: %s", w.Code, w.Body.String())
	}
	var detail map[string]any
	if err := json.NewDecoder(w.Body).Decode(&detail); err != nil {
		t.Fatalf("decode finding detail: %v: %s", err, w.Body.String())
	}
	if detail["trace"] != "trace a" {
		t.Errorf("finding detail missing trace: %+v", detail)
	}
	if detail["commit"] != "abc123" {
		t.Errorf("finding detail missing commit: %+v", detail)
	}
	if detail["suggested_recipients"] != "@owner (CODEOWNERS: a.go)" {
		t.Errorf("finding detail missing suggested_recipients: %+v", detail)
	}
	if detail["sub_path"] != "services/api" {
		t.Errorf("finding detail missing sub_path: %+v", detail)
	}
	verification, ok := detail["verification"].(map[string]any)
	if !ok || verification["status"] != "inconclusive" || verification["score"] != 0.8 {
		t.Errorf("finding detail missing latest verification: %+v", detail["verification"])
	}
	attackPath, ok := detail["attack_path"].(map[string]any)
	if !ok || attackPath["production_viability"] != db.ProductionViabilityNonViable {
		t.Errorf("finding detail missing latest attack path: %+v", detail["attack_path"])
	}
}

func TestAPIListFindingsSubPath(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)
	for _, finding := range []db.Finding{
		{ScanID: scan.ID, RepositoryID: repo.ID, FindingID: "sub", SubPath: "services/api"},
		{ScanID: scan.ID, RepositoryID: repo.ID, FindingID: "root"},
	} {
		s.DB.Create(&finding)
	}
	otherRepo := db.Repository{URL: "https://example.com/other", Name: "other"}
	s.DB.Create(&otherRepo)
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: otherRepo.ID, FindingID: "other-root"})

	for _, tc := range []struct {
		query    string
		wantIDs  []string
		wantPath string
	}{
		{query: "", wantIDs: []string{"root", "sub"}},
		{query: "?sub_path=services%2Fapi", wantIDs: []string{"sub"}, wantPath: "services/api"},
		{query: "?sub_path=.", wantIDs: []string{"root"}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			r := httptest.NewRequest("GET", fmt.Sprintf("/api/repositories/%d/findings%s", repo.ID, tc.query), nil)
			asOperator(r)
			r.Header.Set("Authorization", "Bearer "+scan.APIToken)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
			var rows []map[string]any
			if err := json.NewDecoder(w.Body).Decode(&rows); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if len(rows) != len(tc.wantIDs) {
				t.Fatalf("findings: got %+v, want IDs %v", rows, tc.wantIDs)
			}
			for i, row := range rows {
				if row["finding_id"] != tc.wantIDs[i] {
					t.Errorf("finding %d: got %+v, want ID %q", i, row, tc.wantIDs[i])
				}
				if tc.query != "" && row["sub_path"] != tc.wantPath {
					t.Errorf("finding %d: got sub_path %v, want %q", i, row["sub_path"], tc.wantPath)
				}
				if _, ok := row["sub_path"]; !ok {
					t.Errorf("finding %d missing sub_path: %+v", i, row)
				}
			}
		})
	}
}

func TestAPIListDependencyFindings(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	app, scan := seedRunningScan(t, s)

	// App declares roo via Gemfile (ecosystem "gem", git-pkgs naming).
	s.DB.Create(&db.Dependency{RepositoryID: app.ID, Name: "roo", Ecosystem: "gem", Requirement: "~> 2.10", ManifestPath: "Gemfile", ManifestKind: "manifest", DependencyType: "runtime"})
	s.DB.Create(&db.Dependency{RepositoryID: app.ID, Name: "roo", Ecosystem: "gem", Requirement: "2.10.1", ManifestPath: "Gemfile.lock", ManifestKind: "lockfile", DependencyType: "runtime"})
	s.DB.Create(&db.Dependency{RepositoryID: app.ID, Name: "leftpad", Ecosystem: "npm", ManifestPath: "package.json"})

	// Library repo publishes roo to rubygems (ecosyste.ms naming) and has findings.
	lib := db.Repository{URL: "https://example.com/roo", Name: "roo"}
	s.DB.Create(&lib)
	s.DB.Create(&db.Package{RepositoryID: lib.ID, Name: "roo", Ecosystem: "rubygems"})
	libScan := db.Scan{RepositoryID: lib.ID, Kind: worker.JobSkill, Status: db.ScanDone}
	s.DB.Create(&libScan)
	s.DB.Create(&db.Finding{ScanID: libScan.ID, RepositoryID: lib.ID, Title: "xlsx bomb", Severity: sevHigh, CWE: "CWE-770", Location: "lib/roo/excelx.rb:42", Status: db.FindingReported, Trace: "t", Boundary: "b"})
	s.DB.Create(&db.Finding{ScanID: libScan.ID, RepositoryID: lib.ID, Title: "ods bomb", Severity: "Medium", CWE: "CWE-770", Status: db.FindingAcknowledged})
	s.DB.Create(&db.Finding{ScanID: libScan.ID, RepositoryID: lib.ID, Title: "rejected", Severity: sevHigh, Status: db.FindingRejected})

	// Self-published package on the app repo must not match its own findings.
	s.DB.Create(&db.Package{RepositoryID: app.ID, Name: "leftpad", Ecosystem: "npm"})
	s.DB.Create(&db.Finding{ScanID: scan.ID, RepositoryID: app.ID, Title: "self", Severity: sevHigh, Status: db.FindingNew})

	r := httptest.NewRequest("GET", "/api/repositories/"+strconv.FormatUint(uint64(app.ID), 10)+"/dependency-findings", nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var rows []db.DependencyFinding
	if err := json.NewDecoder(w.Body).Decode(&rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d want=2 (notified roo findings only): %+v", len(rows), rows)
	}
	if rows[0].Severity != sevHigh || rows[0].Package != "roo" {
		t.Errorf("first row should be the High roo finding, got %+v", rows[0])
	}
	if rows[0].Requirement != "2.10.1" {
		t.Errorf("lockfile requirement should win, got %q", rows[0].Requirement)
	}
	if rows[0].LibRepoURL != "https://example.com/roo" {
		t.Errorf("library_repository_url=%q", rows[0].LibRepoURL)
	}

	// Severity filter
	r = httptest.NewRequest("GET", "/api/repositories/"+strconv.FormatUint(uint64(app.ID), 10)+"/dependency-findings?severity=High", nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	rows = nil
	_ = json.NewDecoder(w.Body).Decode(&rows)
	if len(rows) != 1 || rows[0].Title != "xlsx bomb" {
		t.Errorf("severity filter: %+v", rows)
	}
}

func TestDependencyFindings_excludesUnpublishedCrossRepo(t *testing.T) {
	cases := []struct {
		status db.FindingLifecycle
		want   bool
	}{
		{db.FindingNew, false},
		{db.FindingEnriched, false},
		{db.FindingTriaged, false},
		{db.FindingReady, false},
		{db.FindingReported, true},
		{db.FindingAcknowledged, true},
		{db.FindingFixed, true},
		{db.FindingPublished, true},
		{db.FindingRejected, false},
		{db.FindingDuplicate, false},
		{db.FindingNotSecurity, false},
	}
	for _, tc := range cases {
		t.Run(string(tc.status), func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			app, scan := seedRunningScan(t, s)
			pkg := "library-" + string(tc.status)
			s.DB.Create(&db.Dependency{RepositoryID: app.ID, Name: pkg,
				Ecosystem: "npm", ManifestPath: "package.json"})

			libURL := "https://example.com/" + pkg
			lib := db.Repository{URL: libURL, Name: pkg}
			s.DB.Create(&lib)
			s.DB.Create(&db.Package{RepositoryID: lib.ID, Name: pkg, Ecosystem: "npm"})
			libScan := db.Scan{RepositoryID: lib.ID, Kind: worker.JobSkill, Status: db.ScanDone}
			s.DB.Create(&libScan)
			title := "cross-repository-" + string(tc.status)
			f := db.Finding{ScanID: libScan.ID, RepositoryID: lib.ID, Title: title,
				Severity: sevHigh, Status: tc.status, Trace: "private trace",
				Boundary: "private boundary"}
			s.DB.Create(&f)

			path := "/api/repositories/" + strconv.FormatUint(uint64(app.ID), 10) +
				"/dependency-findings"
			r := httptest.NewRequest(http.MethodGet, path, nil)
			asOperator(r)
			r.Header.Set("Authorization", "Bearer "+scan.APIToken)
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			body := w.Body.String()
			var rows []db.DependencyFinding
			if err := json.NewDecoder(strings.NewReader(body)).Decode(&rows); err != nil {
				t.Fatal(err)
			}
			if tc.want {
				if len(rows) != 1 || rows[0].FindingID != f.ID || rows[0].Status != tc.status {
					t.Fatalf("rows = %+v, want the %s finding", rows, tc.status)
				}
				return
			}
			if len(rows) != 0 {
				t.Fatalf("rows = %+v, want no cross-repository data for %s", rows, tc.status)
			}
			for _, secret := range []string{title, libURL, "private trace", "private boundary"} {
				if strings.Contains(body, secret) {
					t.Errorf("response disclosed %q for %s: %s", secret, tc.status, body)
				}
			}
		})
	}
}

func TestAPIRunSkill_profileOverridePersists(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)

	path := "/api/repositories/" + strconv.FormatUint(uint64(repo.ID), 10) + "/skills/metadata/run"
	r := httptest.NewRequest("POST", path, strings.NewReader(`{"profile":"php"}`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 201 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var row db.Scan
	s.DB.Where("skill_id = ?", skill.ID).First(&row)
	if row.Profile != "php" {
		t.Errorf("scan.Profile = %q, want %q", row.Profile, "php")
	}
}

func TestAPIRunSkill_diffRescanOptionsPersist(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)
	baseline := db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "metadata", Commit: "abc"}
	s.DB.Create(&baseline)

	body := fmt.Sprintf(`{"rescan_mode":"diff","baseline_scan_id":%d}`, baseline.ID)
	path := "/api/repositories/" + strconv.FormatUint(uint64(repo.ID), 10) + "/skills/metadata/run"
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 201 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var row db.Scan
	s.DB.Where("skill_id = ? AND status = ?", skill.ID, db.ScanQueued).First(&row)
	if row.RescanMode != db.ScanRescanModeDiff {
		t.Errorf("scan.RescanMode = %q, want diff", row.RescanMode)
	}
	if row.DiffBaseScanID == nil || *row.DiffBaseScanID != baseline.ID {
		t.Errorf("scan.DiffBaseScanID = %v, want %d", row.DiffBaseScanID, baseline.ID)
	}
}

func TestAPIRunSkill_rejectsInvalidRescanMode(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)

	w := runSkillAPIJSON(t, s, repo, scan, "metadata", `{"rescan_mode":"delta"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400. body=%s", w.Code, w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", skill.ID).Count(&count)
	if count != 0 {
		t.Errorf("invalid rescan mode still created %d scans, want 0", count)
	}
}

func TestAPIRunSkill_rejectsMalformedJSON(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)

	w := runSkillAPIJSON(t, s, repo, scan, "metadata", `{"profile":`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400. body=%s", w.Code, w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", skill.ID).Count(&count)
	if count != 0 {
		t.Errorf("malformed request still created %d scans, want 0", count)
	}
}

func TestAPIRunSkill_emptyBodyStillEnqueues(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)

	path := "/api/repositories/" + strconv.FormatUint(uint64(repo.ID), 10) + "/skills/metadata/run"
	r := httptest.NewRequest("POST", path, nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d, want 201. body=%s", w.Code, w.Body)
	}
	var row db.Scan
	if err := s.DB.Where("skill_id = ?", skill.ID).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.Ref != "" || row.Profile != "" {
		t.Errorf("empty-body scan options = ref:%q profile:%q, want zero values", row.Ref, row.Profile)
	}
}

func TestAPIRunSkill_deduplicatesEquivalentOpenScan(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)

	if w := runSkillAPIJSON(t, s, repo, scan, skill.Name, `{}`); w.Code != http.StatusCreated {
		t.Fatalf("first status %d, want 201: %s", w.Code, w.Body)
	}
	if w := runSkillAPIJSON(t, s, repo, scan, skill.Name, `{}`); w.Code != http.StatusConflict {
		t.Fatalf("duplicate status %d, want 409: %s", w.Code, w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", skill.ID).Count(&count)
	if count != 1 {
		t.Errorf("equivalent scans = %d, want 1", count)
	}
}

func TestAPIRunSkill_enforcesRepositoryOpenScanLimit(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	assertRepositoryOpenScanLimit(t, s, DefaultMaxAgentAPIOpenScansPerRepository)
}

func TestAPIRunSkill_enforcesConfiguredRepositoryOpenScanLimit(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.MaxAgentAPIOpenScansPerRepository = 3
	assertRepositoryOpenScanLimit(t, s, 3)
}

const apiEnqueuedBelowLimit = 2

// assertRepositoryOpenScanLimit fills repo to limit open scans and requires the next enqueue to get 429.
func assertRepositoryOpenScanLimit(t *testing.T, s *Server, limit int) {
	t.Helper()
	if limit < apiEnqueuedBelowLimit+1 {
		t.Fatalf("limit %d too small to exercise %d API enqueues", limit, apiEnqueuedBelowLimit)
	}
	repo, scan := seedRunningScan(t, s)

	// The authenticated parent is already one open scan. Seed the slots below
	// the API-enqueued ones with different work; distinct skills keep every
	// request clear of the equivalent-scan guard so only the cap can refuse.
	for i := 1; i < limit-apiEnqueuedBelowLimit; i++ {
		s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanQueued})
	}
	newSkill := func(name string) db.Skill {
		skill := db.Skill{Name: name, Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
		s.DB.Create(&skill)
		return skill
	}
	for i := range apiEnqueuedBelowLimit {
		skill := newSkill("below-limit-" + strconv.Itoa(i))
		if w := runSkillAPIJSON(t, s, repo, scan, skill.Name, `{}`); w.Code != http.StatusCreated {
			t.Fatalf("enqueue %d of %d below limit: status %d, want 201: %s", i+1, apiEnqueuedBelowLimit, w.Code, w.Body)
		}
	}
	skill := newSkill("over-limit")

	w := runSkillAPIJSON(t, s, repo, scan, skill.Name, `{}`)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429: %s", w.Code, w.Body)
	}
	var open int64
	s.DB.Model(&db.Scan{}).
		Where("repository_id = ? AND status IN ?", repo.ID, []db.ScanStatus{db.ScanQueued, db.ScanRunning}).
		Count(&open)
	if open != int64(limit) {
		t.Errorf("open scans = %d, want capped at %d", open, limit)
	}
	var targetCount int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", skill.ID).Count(&targetCount)
	if targetCount != 0 {
		t.Errorf("over-cap request created %d target scans, want 0", targetCount)
	}
}

func TestAPIRunSkill_unknownProfileRejected(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)

	path := "/api/repositories/" + strconv.FormatUint(uint64(repo.ID), 10) + "/skills/metadata/run"
	r := httptest.NewRequest("POST", path, strings.NewReader(`{"profile":"bogus"}`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("status %d, want 400. body=%s", w.Code, w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", skill.ID).Count(&count)
	if count != 0 {
		t.Errorf("rejected enqueue still created %d scans", count)
	}
}

func TestAPIRunSkill_profileMismatchRejected(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "php-only", Description: "m", Body: "b", OutputFile: "report.json",
		Version: 1, Active: true, Source: "ui", RequiresProfile: "php"}
	s.DB.Create(&skill)

	path := "/api/repositories/" + strconv.FormatUint(uint64(repo.ID), 10) + "/skills/php-only/run"
	r := httptest.NewRequest("POST", path, strings.NewReader(`{"profile":"default"}`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("status %d, want 400. body=%s", w.Code, w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", skill.ID).Count(&count)
	if count != 0 {
		t.Errorf("rejected enqueue still created %d scans", count)
	}
}

func TestAPIRunSkill_badRefRejectedAt400(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	skill := db.Skill{Name: "metadata", Description: "m", Body: "b", OutputFile: "report.json", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)

	path := "/api/repositories/" + strconv.FormatUint(uint64(repo.ID), 10) + "/skills/metadata/run"
	r := httptest.NewRequest("POST", path, strings.NewReader(`{"ref":"--upload-pack=/bin/sh"}`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("status %d, want 400. body=%s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "invalid git ref") {
		t.Errorf("response body should name the failure, got %s", w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", skill.ID).Count(&count)
	if count != 0 {
		t.Errorf("rejected enqueue still created %d scans, want 0", count)
	}
}

func TestAPIRunFindingSkill_scopesFindingID(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	prior := db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "security-deep-dive"}
	s.DB.Create(&prior)
	finding := db.Finding{ScanID: prior.ID, RepositoryID: repo.ID, FindingID: "F1", Title: "x", Severity: "High", Status: db.FindingNew}
	s.DB.Create(&finding)
	verify := db.Skill{Name: "verify", Description: "v", Body: "b", OutputFile: "report.json", OutputKind: "verify", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&verify)

	path := "/api/findings/" + strconv.FormatUint(uint64(finding.ID), 10) + "/skills/verify/run"
	r := httptest.NewRequest("POST", path, strings.NewReader("{}"))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 201 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}

	var row db.Scan
	s.DB.Where("skill_id = ?", verify.ID).First(&row)
	if row.FindingID == nil || *row.FindingID != finding.ID {
		t.Errorf("enqueued scan has wrong finding_id: got=%v want=%d", row.FindingID, finding.ID)
	}
	if row.APIToken == "" {
		t.Error("enqueued scan missing api token")
	}

	r = httptest.NewRequest("POST", path, strings.NewReader("{}"))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("duplicate status %d, want 409: %s", w.Code, w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", verify.ID).Count(&count)
	if count != 1 {
		t.Errorf("equivalent finding scans = %d, want 1", count)
	}
}

func TestAPIRunFindingSkill_rejectsMalformedJSON(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	prior := db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "security-deep-dive"}
	s.DB.Create(&prior)
	finding := db.Finding{ScanID: prior.ID, RepositoryID: repo.ID, FindingID: "F1", Title: "x", Severity: "High", Status: db.FindingNew}
	s.DB.Create(&finding)
	verify := db.Skill{Name: "verify", Description: "v", Body: "b", OutputFile: "report.json", OutputKind: "verify", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&verify)

	path := "/api/findings/" + strconv.FormatUint(uint64(finding.ID), 10) + "/skills/verify/run"
	r := httptest.NewRequest("POST", path, strings.NewReader(`{"model":`))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400. body=%s", w.Code, w.Body)
	}
	var count int64
	s.DB.Model(&db.Scan{}).Where("skill_id = ?", verify.ID).Count(&count)
	if count != 0 {
		t.Errorf("malformed request still created %d scans, want 0", count)
	}
}

func TestAPIRunFindingSkill_emptyBodyStillEnqueues(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	prior := db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "security-deep-dive"}
	s.DB.Create(&prior)
	finding := db.Finding{ScanID: prior.ID, RepositoryID: repo.ID, FindingID: "F1", Title: "x", Severity: "High", Status: db.FindingNew}
	s.DB.Create(&finding)
	verify := db.Skill{Name: "verify", Description: "v", Body: "b", OutputFile: "report.json", OutputKind: "verify", Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&verify)

	path := "/api/findings/" + strconv.FormatUint(uint64(finding.ID), 10) + "/skills/verify/run"
	r := httptest.NewRequest("POST", path, nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("status %d, want 201. body=%s", w.Code, w.Body)
	}
	var row db.Scan
	if err := s.DB.Where("skill_id = ?", verify.ID).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	if row.FindingID == nil || *row.FindingID != finding.ID {
		t.Errorf("enqueued scan has wrong finding_id: got=%v want=%d", row.FindingID, finding.ID)
	}
}

func TestAPIScansFilterBySkill(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "metadata"})
	s.DB.Create(&db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone, SkillName: "packages"})

	r := httptest.NewRequest("GET",
		"/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10)+"/scans?skill=metadata", nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	var rows []map[string]any
	_ = json.NewDecoder(w.Body).Decode(&rows)
	if len(rows) != 1 || rows[0]["skill_name"] != "metadata" {
		t.Errorf("filter by skill: %+v", rows)
	}
}

func replaceID(path string, id uint) string {
	return strings.ReplaceAll(path, "%d", strconv.FormatUint(uint64(id), 10))
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	}
	return ""
}

func TestAPIAuth_capsRequestBody(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)

	body := `{"fork":"` + strings.Repeat("x", apiMaxBody) + `"}`
	r := httptest.NewRequest("PATCH", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10), strings.NewReader(body))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code == http.StatusNoContent {
		t.Fatalf("oversized body accepted: status %d", w.Code)
	}
	if w.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400 (decode fails on capped body)", w.Code)
	}
}

// seedScanWithSkill creates a repo + skill (with the given schema) + running
// scan whose APIToken authenticates and whose SkillID points at the skill, so
// validate-report calls resolve a schema to check against.
func seedScanWithSkill(t *testing.T, s *Server, schema string) db.Scan {
	t.Helper()
	repo := db.Repository{URL: "https://example.com/vr", Name: "vr"}
	s.DB.Create(&repo)
	skill := db.Skill{Name: "threat-model", Description: "t", Body: "b", OutputFile: "report.json",
		SchemaJSON: schema, Version: 1, Active: true, Source: "ui"}
	s.DB.Create(&skill)
	now := time.Now()
	scan := db.Scan{
		RepositoryID: repo.ID,
		Kind:         worker.JobSkill,
		Status:       db.ScanRunning,
		SkillID:      &skill.ID,
		SkillName:    skill.Name,
		APIToken:     "tok-vr",
		StartedAt:    &now,
	}
	s.DB.Create(&scan)
	return scan
}

const validateTestSchema = `{
  "type": "object",
  "required": ["tier"],
  "properties": {"tier": {"type": "string"}}
}`

func postValidate(t *testing.T, s *Server, scanID uint, token, body string) (int, map[string]any) {
	t.Helper()
	path := "/api/scans/" + strconv.FormatUint(uint64(scanID), 10) + "/validate-report"
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var out map[string]any
	_ = json.NewDecoder(w.Body).Decode(&out)
	return w.Code, out
}

func TestAPIValidateReport_valid(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	scan := seedScanWithSkill(t, s, validateTestSchema)

	code, out := postValidate(t, s, scan.ID, scan.APIToken, `{"tier":"ready"}`)
	if code != 200 {
		t.Fatalf("status %d, want 200", code)
	}
	if out["valid"] != true {
		t.Errorf("response = %+v, want valid:true", out)
	}
}

func TestAPIValidateReport_invalidMatchesValidator(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	scan := seedScanWithSkill(t, s, validateTestSchema)

	const report = `{"tier":42}`
	code, out := postValidate(t, s, scan.ID, scan.APIToken, report)
	if code != 200 {
		t.Fatalf("status %d, want 200", code)
	}
	if out["valid"] != false {
		t.Fatalf("response = %+v, want valid:false", out)
	}
	want := worker.ValidateReportSchema(validateTestSchema, report)
	if want == "" {
		t.Fatal("expected the validator to reject the report")
	}
	if got, _ := out["errors"].(string); got != want {
		t.Errorf("errors = %q, want %q (must match the harness validator)", got, want)
	}
}

func TestAPIValidateReport_crossScanForbidden(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	scan := seedScanWithSkill(t, s, validateTestSchema)

	// A different running scan with its own token must not validate against
	// scan's ID using its own credentials.
	now := time.Now()
	other := db.Scan{RepositoryID: scan.RepositoryID, Kind: worker.JobSkill, Status: db.ScanRunning,
		SkillID: scan.SkillID, APIToken: "tok-other", StartedAt: &now}
	s.DB.Create(&other)

	code, out := postValidate(t, s, scan.ID, other.APIToken, `{"tier":"ready"}`)
	if code != http.StatusForbidden {
		t.Fatalf("status %d, want 403. body=%+v", code, out)
	}
}

func TestAPIValidateReport_noSchema(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	scan := seedScanWithSkill(t, s, "")

	code, out := postValidate(t, s, scan.ID, scan.APIToken, `{"anything":true}`)
	if code != 200 {
		t.Fatalf("status %d, want 200", code)
	}
	if out["valid"] != true || out["note"] != "skill has no schema" {
		t.Errorf("response = %+v, want valid:true with no-schema note", out)
	}
}

func TestAPIValidateReport_noSkill(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	_, scan := seedRunningScan(t, s) // SkillID is nil

	code, out := postValidate(t, s, scan.ID, scan.APIToken, `{}`)
	if code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400. body=%+v", code, out)
	}
}

func TestAPIValidateReport_oversizedBodyRejected(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	scan := seedScanWithSkill(t, s, validateTestSchema)

	// apiAuth caps every request body at apiMaxBody; a larger report is
	// rejected rather than silently truncated.
	body := `{"tier":"` + strings.Repeat("x", apiMaxBody) + `"}`
	code, _ := postValidate(t, s, scan.ID, scan.APIToken, body)
	if code != http.StatusRequestEntityTooLarge {
		t.Errorf("status %d, want 413", code)
	}
}

// A finding-dedup run can note F18 as subsumed by F44, then a later run can
// merge F44 into F18 as a duplicate. F18 is then the canonical and must not
// be reported as subsumed (issue #1425).
func TestAPIGetFindingSubsumedBy(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)
	child := db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, FindingID: "child", Status: db.FindingTriaged}
	parent := db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, FindingID: "parent", Status: db.FindingTriaged}
	other := db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, FindingID: "other", Status: db.FindingTriaged}
	for _, f := range []*db.Finding{&child, &parent, &other} {
		if err := s.DB.Create(f).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DB.Create(&db.FindingNote{FindingID: child.ID, Body: fmt.Sprintf("%s%d\n\nreason", db.SubsumedNotePrefix, parent.ID)}).Error; err != nil {
		t.Fatal(err)
	}
	subsumedBy := func() any {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/findings/"+strconv.FormatUint(uint64(child.ID), 10), nil)
		asOperator(r)
		r.Header.Set("Authorization", "Bearer "+scan.APIToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("get finding status %d: %s", w.Code, w.Body.String())
		}
		var detail map[string]any
		if err := json.NewDecoder(w.Body).Decode(&detail); err != nil {
			t.Fatal(err)
		}
		return detail["subsumed_by"]
	}
	merge := func(into uint) {
		t.Helper()
		if err := s.DB.Model(&parent).Updates(map[string]any{"status": db.FindingDuplicate, "duplicate_of_id": into}).Error; err != nil {
			t.Fatal(err)
		}
	}

	if got := subsumedBy(); got != float64(parent.ID) {
		t.Errorf("open parent: subsumed_by = %v, want %d", got, parent.ID)
	}
	merge(other.ID)
	if got := subsumedBy(); got != float64(other.ID) {
		t.Errorf("parent merged elsewhere: subsumed_by = %v, want canonical %d", got, other.ID)
	}
	merge(child.ID)
	if got := subsumedBy(); got != nil {
		t.Errorf("parent merged into this finding: subsumed_by = %v, want absent", got)
	}
}

// finding-dedup reads the identity from the repository findings list and the
// finding detail, so both carry it.
func TestAPIFindingIdentity(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)
	f := db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, FindingID: "F1", Title: "Zip slip", Severity: "High",
		Rule: "path-traversal", Anchor: "entry names joined without rejecting parent segments", Instance: "extract API"}
	if err := s.DB.Create(&f).Error; err != nil {
		t.Fatal(err)
	}
	get := func(path string) string {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		asOperator(r)
		r.Header.Set("Authorization", "Bearer "+scan.APIToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for _, body := range []string{
		get(fmt.Sprintf("/api/repositories/%d/findings", repo.ID)),
		get(fmt.Sprintf("/api/findings/%d", f.ID)),
	} {
		for _, want := range []string{`"rule":"path-traversal"`, `"anchor":"entry names joined without rejecting parent segments"`, `"instance":"extract API"`} {
			if !strings.Contains(body, want) {
				t.Errorf("response missing %s: %s", want, body)
			}
		}
	}
}

func TestAPIGetRepository_includesOrigin(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo, scan := seedRunningScan(t, s)
	s.DB.Model(&repo).UpdateColumn("origin", db.RepositoryOriginDependency)

	r := httptest.NewRequest("GET", "/api/repositories/"+strconv.FormatUint(uint64(repo.ID), 10), nil)
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+scan.APIToken)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["origin"] != db.RepositoryOriginDependency {
		t.Errorf("origin = %v, want dependency", body["origin"])
	}
}
