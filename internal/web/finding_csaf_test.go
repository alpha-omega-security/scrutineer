package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gorm.io/gorm"

	"scrutineer/internal/db"
)

const wantAttackVectorNetwork = "NETWORK"

func TestRepoHasDependentsReturnsCountError(t *testing.T) {
	gdb, err := db.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	sqldb, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqldb.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := repoHasDependents(gdb, 1); err == nil {
		t.Fatal("expected count error after closing database")
	}
}

func seedCSAFFinding(t *testing.T, s *Server, mut func(*db.Finding)) db.Finding {
	t.Helper()
	repo := db.Repository{
		URL:      "https://github.com/example/lib.git",
		Name:     "lib",
		FullName: "example/lib",
		HTMLURL:  "https://github.com/example/lib",
	}
	s.DB.Create(&repo)
	scan := db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanDone, SkillName: "security-deep-dive"}
	s.DB.Create(&scan)
	f := db.Finding{
		ScanID:       scan.ID,
		RepositoryID: repo.ID,
		FindingID:    "F1",
		Title:        "ReDoS in pattern matcher",
		Severity:     "High",
		Status:       db.FindingTriaged,
		CWE:          "CWE-79",
		Affected:     "<1.4.2",
		CVEID:        "CVE-2026-0001",
		CVSSVector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		CVSSScore:    9.8,
	}
	if mut != nil {
		mut(&f)
	}
	s.DB.Create(&f)
	dep := db.Dependent{RepositoryID: repo.ID, Name: "downstream-app", Ecosystem: "npm", RepositoryURL: "https://github.com/example/downstream-app"}
	s.DB.Create(&dep)
	return f
}

func decodeCSAF(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("body is not JSON: %v\n%s", err, body)
	}
	return m
}

func getCSAF(t *testing.T, s *Server, id uint) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/findings/"+strconv.FormatUint(uint64(id), 10)+"/csaf.json"))
	return w
}

func TestFindingCSAF_validatesAgainstOfficialSchema(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "scrutineer-finding-") {
		t.Errorf("Content-Disposition = %q", w.Header().Get("Content-Disposition"))
	}

	doc := decodeCSAF(t, w.Body.Bytes())
	docMeta := doc["document"].(map[string]any)
	if docMeta["category"] != "csaf_vex" || docMeta["csaf_version"] != "2.0" {
		t.Errorf("document meta = %+v", docMeta)
	}
	vulns := doc["vulnerabilities"].([]any)
	if len(vulns) != 1 {
		t.Fatalf("vulnerabilities = %d", len(vulns))
	}
	v := vulns[0].(map[string]any)
	if v["cve"] != "CVE-2026-0001" {
		t.Errorf("cve = %v", v["cve"])
	}
	cwe := v["cwe"].(map[string]any)
	if cwe["id"] != "CWE-79" {
		t.Errorf("cwe id = %v", cwe["id"])
	}
	scores := v["scores"].([]any)
	cvss := scores[0].(map[string]any)["cvss_v3"].(map[string]any)
	if cvss["attackVector"] != wantAttackVectorNetwork || cvss["baseSeverity"] != "CRITICAL" {
		t.Errorf("cvss = %+v", cvss)
	}
	ps := v["product_status"].(map[string]any)
	if _, ok := ps["known_affected"]; !ok {
		t.Errorf("product_status missing known_affected: %+v", ps)
	}
}

func TestFindingCSAF_noDependentsReturns404(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	s.DB.Where("repository_id = ?", f.RepositoryID).Delete(&db.Dependent{})
	w := getCSAF(t, s, f.ID)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404: %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "no recorded dependents") {
		t.Errorf("body should explain missing dependents: %s", w.Body)
	}
}

func TestFindingCSAF_omitsCVEWhenAbsent(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.CVEID = ""
		f.CVSSVector = ""
		f.CVSSScore = 0
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	if _, ok := v["cve"]; ok {
		t.Errorf("cve must be omitted when empty: %+v", v)
	}
	tracking := doc["document"].(map[string]any)["tracking"].(map[string]any)
	if tracking["id"] != "scrutineer-finding-"+strconv.FormatUint(uint64(f.ID), 10) {
		t.Errorf("tracking id = %v", tracking["id"])
	}
}

func TestFindingCSAF_perDependentVEX(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	depAffected := db.Dependent{RepositoryID: f.RepositoryID, Name: "downstream-affected", PURL: "pkg:npm/downstream-affected@1.0.0", LatestVersion: "1.0.0"}
	depSafe := db.Dependent{RepositoryID: f.RepositoryID, Name: "downstream-safe", PURL: "pkg:npm/downstream-safe@2.0.0", LatestVersion: "2.0.0"}
	s.DB.Create(&depAffected)
	s.DB.Create(&depSafe)
	s.DB.Create(&db.FindingDependent{FindingID: f.ID, DependentID: depAffected.ID, Status: db.ExposureKnownAffected})
	s.DB.Create(&db.FindingDependent{FindingID: f.ID, DependentID: depSafe.ID,
		Status: db.ExposureKnownNotAffected, Justification: db.JustifVulnerableCodeNotInPath})

	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	ps := v["product_status"].(map[string]any)

	affected := toStringSlice(ps["known_affected"])
	if !slices.Contains(affected, "DEP-"+strconv.FormatUint(uint64(depAffected.ID), 10)) {
		t.Errorf("known_affected missing DEP-%d: %+v", depAffected.ID, affected)
	}
	notAffected := toStringSlice(ps["known_not_affected"])
	if !slices.Contains(notAffected, "DEP-"+strconv.FormatUint(uint64(depSafe.ID), 10)) {
		t.Errorf("known_not_affected missing DEP-%d: %+v", depSafe.ID, notAffected)
	}

	flags := v["flags"].([]any)
	var sawJustif bool
	for _, raw := range flags {
		flag := raw.(map[string]any)
		if flag["label"] == db.JustifVulnerableCodeNotInPath {
			sawJustif = true
			if !slices.Contains(toStringSlice(flag["product_ids"]), "DEP-"+strconv.FormatUint(uint64(depSafe.ID), 10)) {
				t.Errorf("justification flag missing dependent id: %+v", flag)
			}
		}
	}
	if !sawJustif {
		t.Errorf("expected a %s flag, got %+v", db.JustifVulnerableCodeNotInPath, flags)
	}
}

func toStringSlice(v any) []string {
	xs, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestFindingCSAF_rejectedMapsToNotAffected(t *testing.T) {
	for status, wantLabel := range map[db.FindingLifecycle]string{
		db.FindingRejected:    "vulnerable_code_not_present",
		db.FindingNotSecurity: "vulnerable_code_cannot_be_controlled_by_adversary",
	} {
		t.Run(string(status), func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()

			f := seedCSAFFinding(t, s, func(f *db.Finding) {
				f.Status = status
			})
			w := getCSAF(t, s, f.ID)
			if w.Code != 200 {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			doc := decodeCSAF(t, w.Body.Bytes())
			v := doc["vulnerabilities"].([]any)[0].(map[string]any)
			if _, ok := v["product_status"].(map[string]any)["known_not_affected"]; !ok {
				t.Fatalf("known_not_affected expected: %+v", v["product_status"])
			}
			flags, ok := v["flags"].([]any)
			if !ok || len(flags) != 1 {
				t.Fatalf("expected one flag, got %+v", v["flags"])
			}
			flag := flags[0].(map[string]any)
			if flag["label"] != wantLabel {
				t.Errorf("flag label = %v, want %s", flag["label"], wantLabel)
			}
		})
	}
}

// Pins that a recorded fix maps a finding to fixed unless it is not_security.
func TestMapProductStatus_notSecurityIgnoresRecordedFix(t *testing.T) {
	for _, tc := range []struct {
		status db.FindingLifecycle
		fix    string
		want   string
	}{
		{db.FindingNotSecurity, "", csafStatusKnownNotAffected},
		{db.FindingNotSecurity, "abc123", csafStatusKnownNotAffected},
		{db.FindingTriaged, "abc123", csafStatusFixed},
	} {
		if got := mapProductStatus(db.Finding{Status: tc.status, FixCommit: tc.fix}); got != tc.want {
			t.Errorf("%s with fix %q = %q, want %q", tc.status, tc.fix, got, tc.want)
		}
	}
}

func TestFindingCSAF_fixedHasRemediation(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.Status = db.FindingFixed
		f.FixVersion = "1.4.2"
		f.FixCommit = "abc123"
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	if _, ok := v["product_status"].(map[string]any)["fixed"]; !ok {
		t.Errorf("missing fixed bucket: %+v", v["product_status"])
	}
	rem := v["remediations"].([]any)[0].(map[string]any)
	if rem["category"] != "vendor_fix" {
		t.Errorf("rem category = %v", rem["category"])
	}
	if !strings.Contains(rem["details"].(string), "1.4.2") {
		t.Errorf("rem details = %v", rem["details"])
	}
	if !strings.Contains(rem["url"].(string), "abc123") {
		t.Errorf("rem url = %v", rem["url"])
	}
}

func TestFindingCSAF_404ForMissingFinding(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	w := getCSAF(t, s, 99999)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", w.Code)
	}
}

// failQueries makes every query matching pred fail with err.
func failQueries(t *testing.T, s *Server, pred func(*gorm.DB) bool, err error) {
	t.Helper()
	if regErr := s.DB.Callback().Query().Before("gorm:query").Register("test:fail_lookup", func(tx *gorm.DB) {
		if pred(tx) {
			_ = tx.AddError(err)
		}
	}); regErr != nil {
		t.Fatal(regErr)
	}
}

func tableQuery(name string) func(*gorm.DB) bool {
	return func(tx *gorm.DB) bool { return tx.Statement.Table == name }
}

// dependentRowsQuery matches the Dependent row load and not the eligibility
// count, which hits the same table with an *int64 destination.
func dependentRowsQuery(tx *gorm.DB) bool {
	_, ok := tx.Statement.Dest.(*[]db.Dependent)
	return ok
}

func TestFindingCSAF_handlesLookupErrors(t *testing.T) {
	dbErr := errors.New("database unavailable")
	for _, tt := range []struct {
		name       string
		pred       func(*gorm.DB) bool
		err        error
		wantStatus int
		wantBody   string
	}{
		{name: "finding failure", pred: tableQuery("findings"), err: dbErr, wantStatus: http.StatusInternalServerError, wantBody: "failed to load finding"},
		{name: "repository missing", pred: tableQuery("repositories"), err: gorm.ErrRecordNotFound, wantStatus: http.StatusNotFound, wantBody: "404 page not found"},
		{name: "repository failure", pred: tableQuery("repositories"), err: dbErr, wantStatus: http.StatusInternalServerError, wantBody: "failed to load repository"},
		{name: "finding_references", pred: tableQuery("finding_references"), err: dbErr, wantStatus: http.StatusInternalServerError, wantBody: "failed to load finding references"},
		{name: "packages", pred: tableQuery("packages"), err: dbErr, wantStatus: http.StatusInternalServerError, wantBody: "failed to load repository packages"},
		{name: "finding_dependents", pred: tableQuery("finding_dependents"), err: dbErr, wantStatus: http.StatusInternalServerError, wantBody: "failed to load finding dependents"},
		{name: "dependents", pred: dependentRowsQuery, err: dbErr, wantStatus: http.StatusInternalServerError, wantBody: "failed to load dependents"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()

			f := seedCSAFFinding(t, s, nil)
			dep := db.Dependent{RepositoryID: f.RepositoryID, Name: "linked-app", Ecosystem: "npm"}
			s.DB.Create(&dep)
			s.DB.Create(&db.FindingDependent{FindingID: f.ID, DependentID: dep.ID, Status: db.ExposureKnownAffected})
			failQueries(t, s, tt.pred, tt.err)

			w := getCSAF(t, s, f.ID)
			if body := strings.TrimSpace(w.Body.String()); w.Code != tt.wantStatus || body != tt.wantBody {
				t.Errorf("status = %d, body = %q; want %d, %q", w.Code, body, tt.wantStatus, tt.wantBody)
			}
		})
	}
}

// Older rows may carry a populated vector with a stale CVSSScore == 0
// (the column wasn't kept in sync before #8). Export must still emit a
// correct score so downstream consumers don't see baseScore: 0 next to
// a CRITICAL vector.
func TestFindingCSAF_scoreDerivedFromVectorIgnoresStoredScore(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.CVSSScore = 0
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	cvss := v["scores"].([]any)[0].(map[string]any)["cvss_v3"].(map[string]any)
	if cvss["baseScore"].(float64) != 9.8 || cvss["baseSeverity"] != "CRITICAL" {
		t.Errorf("baseScore = %v, baseSeverity = %v; want 9.8 / CRITICAL", cvss["baseScore"], cvss["baseSeverity"])
	}
}

// parseCVSSv3Vector tolerates a truncated vector (returns a partial
// struct) but the shared CVSS parser rejects it; the scores block must be omitted
// rather than emitted with a fabricated baseScore: 0.
func TestFindingCSAF_partialVectorOmitsScores(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.CVSSVector = "CVSS:3.1/AV:N/AC:L"
		f.CVSSScore = 0
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	if _, ok := v["scores"]; ok {
		t.Errorf("scores must be omitted when vector is unparseable by the shared CVSS parser: %+v", v["scores"])
	}
}

func TestFindingCSAF_malformedCVSSVectorIsOmitted(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.CVSSVector = "not-a-vector"
		f.CVSSScore = 5.0
		f.Severity = "Medium"
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	if _, ok := v["scores"]; ok {
		t.Errorf("scores must be omitted when vector is malformed: %+v", v["scores"])
	}
}

func TestFindingCSAF_emitsAuditNotes(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.Trace = "trace text"
		f.Boundary = "boundary text"
		f.Reach = "reach text"
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	notes := v["notes"].([]any)
	titles := map[string]bool{}
	for _, n := range notes {
		titles[n.(map[string]any)["title"].(string)] = true
	}
	for _, want := range []string{"trace", "boundary", "reach"} {
		if !titles[want] {
			t.Errorf("missing note %q in %+v", want, titles)
		}
	}
}

func TestFindingCSAF_workaroundResolutionAddsRemediation(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.Status = db.FindingTriaged
		f.Resolution = db.ResolutionWorkaround
		f.Trace = "Disable feature X via config flag."
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	rem := v["remediations"].([]any)
	var workaround map[string]any
	for _, r := range rem {
		m := r.(map[string]any)
		if m["category"] == "workaround" {
			workaround = m
			break
		}
	}
	if workaround == nil {
		t.Fatalf("workaround remediation missing: %+v", rem)
	}
	if !strings.Contains(workaround["details"].(string), "Workaround") {
		t.Errorf("workaround details = %v", workaround["details"])
	}
}

func TestFindingCSAF_referencesMappedFromFindingRefs(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	s.DB.Create(&db.FindingReference{FindingID: f.ID, URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001", Tags: "cve", Summary: "NVD"})
	s.DB.Create(&db.FindingReference{FindingID: f.ID, URL: "https://github.com/example/lib/pull/42", Tags: "pr"})

	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	refs := v["references"].([]any)
	if len(refs) != 2 {
		t.Fatalf("references = %d, want 2", len(refs))
	}
	urls := map[string]string{}
	for _, r := range refs {
		m := r.(map[string]any)
		if m["category"] != "external" {
			t.Errorf("category = %v", m["category"])
		}
		urls[m["url"].(string)], _ = m["summary"].(string)
	}
	if urls["https://nvd.nist.gov/vuln/detail/CVE-2026-0001"] != "NVD" {
		t.Errorf("NVD summary missing: %+v", urls)
	}
	if urls["https://github.com/example/lib/pull/42"] != "pr" {
		t.Errorf("PR summary should fall back to Tags: %+v", urls)
	}
}

func TestFindingCSAF_duplicateReturns410(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.Status = db.FindingDuplicate
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != http.StatusGone {
		t.Fatalf("status %d, want 410", w.Code)
	}
}

func TestFindingCSAF_publishedWithoutFixStaysAffected(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.Status = db.FindingPublished
		f.FixVersion = ""
		f.FixCommit = ""
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	ps := v["product_status"].(map[string]any)
	if _, ok := ps["known_affected"]; !ok {
		t.Errorf("Published without fix should be known_affected: %+v", ps)
	}
}

func TestFindingCSAF_publishedWithFixIsFixed(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.Status = db.FindingPublished
		f.FixVersion = "1.0.1"
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	if _, ok := v["product_status"].(map[string]any)["fixed"]; !ok {
		t.Errorf("Published+fix should be fixed: %+v", v["product_status"])
	}
}

func TestFindingCSAF_referenceSummaryFallsBackToURL(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	s.DB.Create(&db.FindingReference{FindingID: f.ID, URL: "https://example.com/x"})

	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	ref := v["references"].([]any)[0].(map[string]any)
	if ref["summary"] != "https://example.com/x" {
		t.Errorf("summary fallback to URL expected, got %v", ref["summary"])
	}
}

func TestSeverityLabel_derivesFromScoreOnly(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{0.0, "NONE"},
		{0.1, "LOW"},
		{3.9, "LOW"},
		{4.0, "MEDIUM"},
		{6.9, "MEDIUM"},
		{7.0, "HIGH"},
		{8.9, "HIGH"},
		{9.0, "CRITICAL"},
		{9.8, "CRITICAL"},
		{10.0, "CRITICAL"},
	}
	for _, tc := range cases {
		if got := severityLabel(tc.score); got != tc.want {
			t.Errorf("severityLabel(%v) = %q, want %q", tc.score, got, tc.want)
		}
	}
}

func TestCSAFProductSuffix(t *testing.T) {
	cases := []struct {
		name string
		in   db.Finding
		want string
	}{
		{"uses FindingID when set", db.Finding{ID: 7, FindingID: "F3"}, "F3"},
		{"falls back to numeric ID", db.Finding{ID: 7, FindingID: ""}, "7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := csafProductSuffix(tc.in); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFindingCSAF_purlFromPackages(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	s.DB.Create(&db.Package{RepositoryID: f.RepositoryID, Name: "lib", Ecosystem: "npm", PURL: "pkg:npm/lib@1.0.0"})
	s.DB.Create(&db.Package{RepositoryID: f.RepositoryID, Name: "lib-go", Ecosystem: "go", PURL: "pkg:golang/example/lib@1.0.0"})

	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	tree := doc["product_tree"].(map[string]any)
	branches := tree["branches"].([]any)[0].(map[string]any)["branches"].([]any)
	if len(branches) != 3 {
		t.Fatalf("expected 3 product branches (base + 2 packages), got %d", len(branches))
	}
	var purls []string
	for _, b := range branches {
		p := b.(map[string]any)["product"].(map[string]any)
		if helper, ok := p["product_identification_helper"].(map[string]any); ok {
			purls = append(purls, helper["purl"].(string))
		}
	}
	if len(purls) != 2 {
		t.Fatalf("expected 2 PURLs, got %d: %v", len(purls), purls)
	}
}

func TestFindingCSAF_noPurlWhenNoPackages(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	tree := doc["product_tree"].(map[string]any)
	branches := tree["branches"].([]any)[0].(map[string]any)["branches"].([]any)
	if len(branches) != 1 {
		t.Fatalf("expected 1 product branch (base only), got %d", len(branches))
	}
	p := branches[0].(map[string]any)["product"].(map[string]any)
	if _, ok := p["product_identification_helper"]; ok {
		t.Errorf("product_identification_helper should be absent without packages")
	}
}

func TestFindingCSAF_wontfixEmitsFlag(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, func(f *db.Finding) {
		f.Status = db.FindingTriaged
		f.Resolution = db.ResolutionWontfix
	})
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	if _, ok := v["product_status"].(map[string]any)["known_not_affected"]; !ok {
		t.Fatalf("wontfix should be known_not_affected: %+v", v["product_status"])
	}
	flags := v["flags"].([]any)
	if len(flags) != 1 {
		t.Fatalf("expected 1 flag, got %d", len(flags))
	}
	if flags[0].(map[string]any)["label"] != "vulnerable_code_not_present" {
		t.Errorf("flag label = %v", flags[0].(map[string]any)["label"])
	}
}

func TestFindingCSAF_noFlagWhenNotKnownNotAffected(t *testing.T) {
	s, done := newTestServer(t)
	defer done()

	f := seedCSAFFinding(t, s, nil)
	w := getCSAF(t, s, f.ID)
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	doc := decodeCSAF(t, w.Body.Bytes())
	v := doc["vulnerabilities"].([]any)[0].(map[string]any)
	if _, ok := v["flags"]; ok {
		t.Errorf("flags should not be emitted for known_affected: %+v", v["flags"])
	}
}

func TestParseCVSSv3Vector(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   *csafCVSSv3
		isNil  bool
		checks func(*testing.T, *csafCVSSv3)
	}{
		{
			name: "full v3.1",
			in:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			checks: func(t *testing.T, c *csafCVSSv3) {
				if c.Version != "3.1" || c.AttackVector != wantAttackVectorNetwork || c.AttackComplexity != "LOW" {
					t.Errorf("parsed = %+v", c)
				}
				if c.Scope != "UNCHANGED" || c.AvailabilityImpact != "HIGH" {
					t.Errorf("parsed = %+v", c)
				}
			},
		},
		{
			name: "v3.0 prefix",
			in:   "CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N",
			checks: func(t *testing.T, c *csafCVSSv3) {
				if c.Version != "3.0" {
					t.Errorf("version = %q", c.Version)
				}
				if c.AttackVector != "LOCAL" || c.UserInteraction != "REQUIRED" || c.AvailabilityImpact != "NONE" {
					t.Errorf("parsed = %+v", c)
				}
			},
		},
		{
			name:  "missing prefix",
			in:    "AV:N/AC:L",
			isNil: true,
		},
		{
			name: "unknown keys ignored",
			in:   "CVSS:3.1/XX:Y/AV:N",
			checks: func(t *testing.T, c *csafCVSSv3) {
				if c.AttackVector != wantAttackVectorNetwork {
					t.Errorf("parsed = %+v", c)
				}
			},
		},
		{
			name: "duplicate keys: last wins",
			in:   "CVSS:3.1/AV:L/AV:N",
			checks: func(t *testing.T, c *csafCVSSv3) {
				if c.AttackVector != wantAttackVectorNetwork {
					t.Errorf("AV = %q", c.AttackVector)
				}
			},
		},
		{
			name:  "no key/value pairs",
			in:    "CVSS:3.1",
			isNil: true,
		},
		{
			name:  "v4.0 not supported, returns nil",
			in:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			isNil: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCVSSv3Vector(tc.in)
			if tc.isNil {
				if got != nil {
					t.Fatalf("want nil, got %+v", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("got nil")
			}
			if tc.checks != nil {
				tc.checks(t, got)
			}
		})
	}
}

func TestBuildScoreMulti_trimsCVSSVector(t *testing.T) {
	// CSAF's embedded CVSS schema anchors vectorString, so a stored value
	// with surrounding whitespace must be trimmed before emission.
	const want = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	f := db.Finding{CVSSVector: "  " + want + "\n"}
	got := buildScoreMulti(f, []string{"pkg:npm/example"})
	if got == nil || got.CVSSv3 == nil {
		t.Fatal("buildScoreMulti = nil for padded valid vector")
	}
	if got.CVSSv3.VectorString != want {
		t.Errorf("VectorString = %q, want %q", got.CVSSv3.VectorString, want)
	}
	if got.CVSSv3.BaseScore != 9.8 {
		t.Errorf("BaseScore = %v, want 9.8", got.CVSSv3.BaseScore)
	}
}
