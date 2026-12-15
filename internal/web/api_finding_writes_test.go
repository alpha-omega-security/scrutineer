package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"scrutineer/internal/db"
)

// seedFindingForAPI returns a finding plus the bearer token a skill running
// against the same repo would present. A second repo+scan provides a token
// that must NOT be allowed to act on the finding.
func seedFindingForAPI(t *testing.T, s *Server) (db.Finding, string, string) {
	t.Helper()
	repo, scan := seedRunningScan(t, s)
	skID := uint(1)
	s.DB.Model(&scan).Update("skill_id", &skID)
	scan.SkillID = &skID
	f := db.Finding{ScanID: scan.ID, RepositoryID: repo.ID, Title: "t",
		Severity: "High", Status: db.FindingNew}
	s.DB.Create(&f)

	other := db.Repository{URL: "https://example.com/other", Name: "other"}
	s.DB.Create(&other)
	otherScan := db.Scan{RepositoryID: other.ID, Kind: "skill", Status: db.ScanRunning,
		APIToken: "tok-other"}
	s.DB.Create(&otherScan)
	return f, scan.APIToken, otherScan.APIToken
}

func apiReq(t *testing.T, s *Server, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	asOperator(r)
	r.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// seedEarlierFindingForAPI creates a finding from a completed scan and a
// separate running scan on the same repository. The running scan starts
// repository-scoped; individual tests may bind it to the finding explicitly.
func seedEarlierFindingForAPI(t *testing.T, s *Server) (db.Finding, db.Scan) {
	t.Helper()
	repo, running := seedRunningScan(t, s)
	prior := db.Scan{RepositoryID: repo.ID, Kind: "skill", Status: db.ScanDone}
	if err := s.DB.Create(&prior).Error; err != nil {
		t.Fatal(err)
	}
	f := db.Finding{ScanID: prior.ID, RepositoryID: repo.ID, Title: "earlier finding",
		Severity: "High", Status: db.FindingNew}
	if err := s.DB.Create(&f).Error; err != nil {
		t.Fatal(err)
	}
	return f, running
}

func scopeAPITokenToFinding(t *testing.T, s *Server, token string, findingID uint) {
	t.Helper()
	if err := s.DB.Model(&db.Scan{}).Where("api_token = ?", token).
		Update("finding_id", findingID).Error; err != nil {
		t.Fatal(err)
	}
}

func seedSiblingFindingForAPI(t *testing.T, s *Server, f db.Finding) db.Finding {
	t.Helper()
	sibling := db.Finding{ScanID: f.ScanID, RepositoryID: f.RepositoryID,
		Title: "sibling finding", Severity: "High", Status: db.FindingNew}
	if err := s.DB.Create(&sibling).Error; err != nil {
		t.Fatal(err)
	}
	return sibling
}

func TestAPIPatchFinding(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, otherTok := seedFindingForAPI(t, s)
	path := fmt.Sprintf("/api/findings/%d", f.ID)
	scopeAPITokenToFinding(t, s, tok, f.ID)

	w := apiReq(t, s, "PATCH", path, tok,
		`{"fields":{"severity":"Critical","cve_id":"CVE-2026-12345"},"by":"disclose"}`)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", w.Code, w.Body)
	}
	var got db.Finding
	s.DB.First(&got, f.ID)
	if got.Severity != "Critical" || got.CVEID != "CVE-2026-12345" {
		t.Errorf("finding = severity=%q cve=%q after patch", got.Severity, got.CVEID)
	}
	var hist []db.FindingHistory
	s.DB.Where("finding_id = ? AND source = ?", f.ID, db.SourceModel).Find(&hist)
	if len(hist) != 2 {
		t.Errorf("history rows = %d, want 2 with source=model_suggested", len(hist))
	}

	// validateFindingField surfaces as 422.
	w = apiReq(t, s, "PATCH", path, tok, `{"fields":{"ghsa_id":"not-a-ghsa"}}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("invalid ghsa_id: status = %d, want 422", w.Code)
	}

	// Unknown field rejected.
	w = apiReq(t, s, "PATCH", path, tok, `{"fields":{"nope":"x"}}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("unknown field: status = %d, want 422", w.Code)
	}

	// Bad JSON.
	w = apiReq(t, s, "PATCH", path, tok, `not json`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad json: status = %d, want 400", w.Code)
	}

	// A scan on a different repo cannot edit this finding.
	w = apiReq(t, s, "PATCH", path, otherTok, `{"fields":{"severity":"Low"}}`)
	if w.Code != http.StatusForbidden {
		t.Errorf("cross-repo: status = %d, want 403", w.Code)
	}

	// Missing finding.
	w = apiReq(t, s, "PATCH", "/api/findings/999999", tok, `{"fields":{"severity":"Low"}}`)
	if w.Code != http.StatusNotFound {
		t.Errorf("missing finding: status = %d, want 404", w.Code)
	}
}

func TestApiPatchFinding_refusesForeignFindingStatus(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, scan := seedEarlierFindingForAPI(t, s)

	w := apiReq(t, s, http.MethodPatch, fmt.Sprintf("/api/findings/%d", f.ID),
		scan.APIToken, `{"fields":{"status":"reported"}}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "scoped finding") {
		t.Errorf("body does not name the finding-scope constraint: %s", w.Body)
	}
	var got db.Finding
	if err := s.DB.First(&got, f.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != db.FindingNew {
		t.Fatalf("finding status = %q, want unchanged %q", got.Status, db.FindingNew)
	}
}

func TestApiPatchFinding_refusesForeignFindingSeverity(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, scan := seedEarlierFindingForAPI(t, s)
	sibling := seedSiblingFindingForAPI(t, s, f)
	scopeAPITokenToFinding(t, s, scan.APIToken, sibling.ID)

	w := apiReq(t, s, http.MethodPatch, fmt.Sprintf("/api/findings/%d", f.ID),
		scan.APIToken, `{"fields":{"severity":"Low"}}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "scoped finding") {
		t.Errorf("body does not name the finding-scope constraint: %s", w.Body)
	}
	var got db.Finding
	if err := s.DB.First(&got, f.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Severity != "High" {
		t.Fatalf("finding severity = %q, want unchanged High", got.Severity)
	}
	var historyCount int64
	if err := s.DB.Model(&db.FindingHistory{}).Where("finding_id = ?", f.ID).
		Count(&historyCount).Error; err != nil {
		t.Fatal(err)
	}
	if historyCount != 0 {
		t.Fatalf("history rows = %d, want 0", historyCount)
	}
}

func TestApiPatchFinding_allowsOwnFindingScopedStatus(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, scan := seedEarlierFindingForAPI(t, s)
	if err := s.DB.Model(&scan).Update("finding_id", f.ID).Error; err != nil {
		t.Fatal(err)
	}

	w := apiReq(t, s, http.MethodPatch, fmt.Sprintf("/api/findings/%d", f.ID),
		scan.APIToken, `{"fields":{"status":"reported"},"by":"report-upstream"}`)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", w.Code, w.Body)
	}
	var got db.Finding
	if err := s.DB.First(&got, f.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != db.FindingReported {
		t.Fatalf("finding status = %q, want %q", got.Status, db.FindingReported)
	}
}

func TestApiPatchFinding_refusesGateOwnedFields(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	scopeAPITokenToFinding(t, s, tok, f.ID)
	path := fmt.Sprintf("/api/findings/%d", f.ID)

	spec := apiReq(t, s, "GET", "/api/openapi.yaml", tok, "")
	if spec.Code != http.StatusOK {
		t.Fatalf("fetch API contract: status = %d; body=%s", spec.Code, spec.Body)
	}
	var doc openAPIDoc
	if err := yaml.Unmarshal(spec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	schema := openAPIRequestSchema(t, doc, "/findings/{id}", "patch")
	properties := openAPIMap(t, schema["properties"], "finding PATCH properties")
	fields := openAPIMap(t, properties["fields"], "finding PATCH fields")
	allowedFields, ok := fields["description"].(string)
	if !ok || allowedFields == "" {
		t.Fatal("finding PATCH has no documented allowed fields")
	}
	for _, field := range []string{"suggested_fix", "suggested_fix_commit"} {
		if strings.Contains(allowedFields, field) {
			t.Errorf("API contract advertises forbidden field %s as writable", field)
		}
		body := fmt.Sprintf(`{"fields":{%q:"--- a/x\n+++ b/x\n"}}`, field)
		w := apiReq(t, s, "PATCH", path, tok, body)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s via scan token: status = %d, want 403; body=%s", field, w.Code, w.Body)
		}
	}
	var got db.Finding
	if err := s.DB.First(&got, f.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.SuggestedFix != "" || got.SuggestedFixCommit != "" {
		t.Fatalf("gate-owned fields written despite 403: fix=%q commit=%q", got.SuggestedFix, got.SuggestedFixCommit)
	}
}

func TestApiPatchFinding_refusesMinimizedReproducer(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	scopeAPITokenToFinding(t, s, tok, f.ID)

	body := `{"fields":{"minimized_reproducer":"` + "```sh filename=run.sh\\n./crash\\n```" + `"}}`
	w := apiReq(t, s, http.MethodPatch, fmt.Sprintf("/api/findings/%d", f.ID), tok, body)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%s", w.Code, w.Body)
	}
	var got db.Finding
	if err := s.DB.First(&got, f.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.MinimizedReproducer != "" {
		t.Fatalf("minimized_reproducer written despite 403: %q", got.MinimizedReproducer)
	}

	var doc openAPIDoc
	if err := yaml.Unmarshal(apiReq(t, s, "GET", "/api/openapi.yaml", tok, "").Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	fields := openAPIMap(t, openAPIMap(t, openAPIRequestSchema(t, doc, "/findings/{id}", "patch")["properties"], "properties")["fields"], "fields")
	if allowed, _ := fields["description"].(string); strings.Contains(allowed, "minimized_reproducer") {
		t.Error("API contract advertises minimized_reproducer as writable")
	}
}

func TestApiPatchFinding_refusesSuppressiveStatus(t *testing.T) {
	for _, status := range []db.FindingLifecycle{db.FindingRejected, db.FindingDuplicate, db.FindingNotSecurity} {
		for _, scope := range []string{"matching", "missing", "wrong"} {
			t.Run(string(status)+"/"+scope, func(t *testing.T) {
				s, done := newTestServer(t)
				defer done()
				f, scan := seedEarlierFindingForAPI(t, s)
				switch scope {
				case "matching":
					scopeAPITokenToFinding(t, s, scan.APIToken, f.ID)
				case "wrong":
					sibling := seedSiblingFindingForAPI(t, s, f)
					scopeAPITokenToFinding(t, s, scan.APIToken, sibling.ID)
				}

				body := fmt.Sprintf(`{"fields":{"status":%q}}`, status)
				w := apiReq(t, s, http.MethodPatch, fmt.Sprintf("/api/findings/%d", f.ID),
					scan.APIToken, body)
				if w.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want 403; body=%s", w.Code, w.Body)
				}
				if !strings.Contains(w.Body.String(), "rejected") ||
					!strings.Contains(w.Body.String(), "duplicate") ||
					!strings.Contains(w.Body.String(), "not_security") {
					t.Errorf("body does not name the suppressive-status constraint: %s", w.Body)
				}
				var got db.Finding
				if err := s.DB.First(&got, f.ID).Error; err != nil {
					t.Fatal(err)
				}
				if got.Status != db.FindingNew {
					t.Fatalf("finding status = %q, want unchanged %q", got.Status, db.FindingNew)
				}
			})
		}
	}
}

func TestApiPatchFinding_allowsRepoScopedReferences(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, scan := seedEarlierFindingForAPI(t, s)

	w := apiReq(t, s, http.MethodPost,
		fmt.Sprintf("/api/findings/%d/references", f.ID), scan.APIToken,
		`{"url":"https://example.com/staging/1","tags":"staging-issue"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", w.Code, w.Body)
	}
	var count int64
	if err := s.DB.Model(&db.FindingReference{}).Where("finding_id = ?", f.ID).
		Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("reference rows = %d, want 1", count)
	}
}

func TestAPIPatchFindingAtomicRollback(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	path := fmt.Sprintf("/api/findings/%d", f.ID)
	scopeAPITokenToFinding(t, s, tok, f.ID)

	w := apiReq(t, s, "PATCH", path, tok,
		`{"fields":{"cve_id":"CVE-2026-12345","ghsa_id":"not-a-ghsa"},"by":"disclose"}`)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body=%s", w.Code, w.Body)
	}

	var got db.Finding
	s.DB.First(&got, f.ID)
	if got.CVEID != "" || got.GHSAID != "" {
		t.Fatalf("finding fields committed despite failed patch: cve=%q ghsa=%q", got.CVEID, got.GHSAID)
	}
	var hist []db.FindingHistory
	s.DB.Where("finding_id = ?", f.ID).Find(&hist)
	if len(hist) != 0 {
		t.Fatalf("history rows = %d, want 0 after rollback: %+v", len(hist), hist)
	}
}

func TestAPIPatchFindingCVSSSyncsInsideTransaction(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	path := fmt.Sprintf("/api/findings/%d", f.ID)
	scopeAPITokenToFinding(t, s, tok, f.ID)
	const vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

	w := apiReq(t, s, "PATCH", path, tok,
		`{"fields":{"cvss_vector":"`+vec+`","severity":"Critical"},"by":"disclose"}`)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", w.Code, w.Body)
	}

	var got db.Finding
	s.DB.First(&got, f.ID)
	if got.CVSSVector != vec || got.CVSSScore != 9.8 || got.Severity != "Critical" {
		t.Fatalf("finding after patch: vector=%q score=%v severity=%q", got.CVSSVector, got.CVSSScore, got.Severity)
	}
	var hist []db.FindingHistory
	s.DB.Where("finding_id = ?", f.ID).Order("field").Find(&hist)
	fields := make([]string, 0, len(hist))
	for _, h := range hist {
		fields = append(fields, h.Field)
	}
	want := []string{"cvss_score", "cvss_vector", "severity"}
	if fmt.Sprint(fields) != fmt.Sprint(want) {
		t.Fatalf("history fields = %v, want %v", fields, want)
	}
}

// TestAPIFindingChildCollections covers the POST-then-GET round trip for the
// three sibling child collections (notes, communications, references). They
// share findingScoped and the same JSON-body shape, so a table keeps the
// per-collection differences (path, body, the field that proves the row
// landed) in one place.
func TestAPIFindingChildCollections(t *testing.T) {
	cases := []struct {
		name, suffix, createBody, listField, want string
	}{
		{
			name:       "notes",
			suffix:     "notes",
			createBody: `{"body":"triaged: real bug","by":"disclose"}`,
			listField:  "Body", want: "triaged: real bug",
		},
		{
			name:       "communications",
			suffix:     "communications",
			createBody: `{"channel":"email","direction":"outbound","actor":"alice","body":"sent disclosure","at":"2026-06-01T09:00:00Z"}`,
			listField:  "Channel", want: "email",
		},
		{
			name:       "references",
			suffix:     "references",
			createBody: `{"url":"https://example.com/advisory","tags":"advisory","summary":"upstream advisory"}`,
			listField:  "URL", want: "https://example.com/advisory",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			f, tok, otherTok := seedFindingForAPI(t, s)
			path := fmt.Sprintf("/api/findings/%d/%s", f.ID, tc.suffix)

			w := apiReq(t, s, "POST", path, tok, tc.createBody)
			if w.Code != http.StatusCreated {
				t.Fatalf("create status = %d, want 201; body=%s", w.Code, w.Body)
			}

			if w := apiReq(t, s, "POST", path, tok, `not json`); w.Code != http.StatusBadRequest {
				t.Errorf("bad json: status = %d, want 400", w.Code)
			}

			w = apiReq(t, s, "GET", path, tok, "")
			if w.Code != http.StatusOK {
				t.Fatalf("list status = %d", w.Code)
			}
			var rows []map[string]any
			_ = json.NewDecoder(w.Body).Decode(&rows)
			if len(rows) != 1 || rows[0][tc.listField] != tc.want {
				t.Errorf("list = %+v, want 1 row with %s=%q", rows, tc.listField, tc.want)
			}

			if w := apiReq(t, s, "GET", path, otherTok, ""); w.Code != http.StatusForbidden {
				t.Errorf("cross-repo list: status = %d, want 403", w.Code)
			}
			if w := apiReq(t, s, "GET", fmt.Sprintf("/api/findings/999999/%s", tc.suffix), tok, ""); w.Code != http.StatusNotFound {
				t.Errorf("missing finding: status = %d, want 404", w.Code)
			}
		})
	}
}

// The 422 paths differ per collection (notes reject empty body, references
// reject empty url, communications accept anything), so they get their own
// targeted checks.
func TestAPIFindingChildCollections_validation(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)

	if w := apiReq(t, s, "POST", fmt.Sprintf("/api/findings/%d/notes", f.ID), tok, `{"body":"  "}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("empty note body: status = %d, want 422", w.Code)
	}
	if w := apiReq(t, s, "POST", fmt.Sprintf("/api/findings/%d/references", f.ID), tok, `{"url":""}`); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("empty reference url: status = %d, want 422", w.Code)
	}
}

func TestAPISetFindingLabels(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	path := fmt.Sprintf("/api/findings/%d/labels", f.ID)

	w := apiReq(t, s, "PUT", path, tok, `{"labels":["wontfix","needs-info"]}`)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body=%s", w.Code, w.Body)
	}
	var got db.Finding
	s.DB.Preload("Labels").First(&got, f.ID)
	if len(got.Labels) != 2 {
		t.Errorf("labels = %+v, want 2", got.Labels)
	}

	// Clearing.
	w = apiReq(t, s, "PUT", path, tok, `{"labels":[]}`)
	if w.Code != http.StatusNoContent {
		t.Fatalf("clear status = %d", w.Code)
	}
	s.DB.Preload("Labels").First(&got, f.ID)
	if len(got.Labels) != 0 {
		t.Errorf("labels after clear = %+v, want 0", got.Labels)
	}

	if w := apiReq(t, s, "PUT", path, tok, `not json`); w.Code != http.StatusBadRequest {
		t.Errorf("bad json: status = %d, want 400", w.Code)
	}
}

// A body that omits labels, or sends null, must not be read as "replace with
// the empty set": that let a malformed request silently wipe analyst-set
// labels and still answer 204 (#710). A present array still clears.
func TestAPISetFindingLabels_rejectsMissingLabelsArray(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	path := fmt.Sprintf("/api/findings/%d/labels", f.ID)

	if w := apiReq(t, s, "PUT", path, tok, `{"labels":["wontfix","needs-info"]}`); w.Code != http.StatusNoContent {
		t.Fatalf("seed labels: status = %d, want 204; body=%s", w.Code, w.Body)
	}

	for _, body := range []string{`{}`, `{"labels":null}`, `{"other":"field"}`} {
		w := apiReq(t, s, "PUT", path, tok, body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("PUT %s: status = %d, want 400", body, w.Code)
		}
		var got db.Finding
		s.DB.Preload("Labels").First(&got, f.ID)
		if len(got.Labels) != 2 {
			t.Errorf("PUT %s cleared labels: have %d, want the 2 already set", body, len(got.Labels))
		}
	}

	// The explicit clear-all still works, so the fix does not cost the caller
	// the one way it had to empty the set.
	if w := apiReq(t, s, "PUT", path, tok, `{"labels":[]}`); w.Code != http.StatusNoContent {
		t.Fatalf("explicit clear: status = %d, want 204; body=%s", w.Code, w.Body)
	}
	var got db.Finding
	s.DB.Preload("Labels").First(&got, f.ID)
	if len(got.Labels) != 0 {
		t.Errorf("labels after explicit clear = %+v, want 0", got.Labels)
	}
}

// Blank and whitespace-only names are trimmed and skipped by
// db.SetFindingLabels, so an array of nothing but blanks reaches the
// association layer as the empty set and clears the finding. That is existing
// behaviour and #710 deliberately leaves it alone; it is pinned here so the
// handler comment and the OpenAPI description cannot drift away from what the
// code actually does.
func TestAPISetFindingLabels_blankNamesAreIgnored(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	path := fmt.Sprintf("/api/findings/%d/labels", f.ID)

	seed := func(t *testing.T) {
		t.Helper()
		if w := apiReq(t, s, "PUT", path, tok, `{"labels":["wontfix","needs-info"]}`); w.Code != http.StatusNoContent {
			t.Fatalf("seed labels: status = %d, want 204; body=%s", w.Code, w.Body)
		}
	}

	for _, body := range []string{`{"labels":[""]}`, `{"labels":[" "]}`, `{"labels":["  ","\t"]}`} {
		seed(t)
		w := apiReq(t, s, "PUT", path, tok, body)
		if w.Code != http.StatusNoContent {
			t.Errorf("PUT %s: status = %d, want 204", body, w.Code)
		}
		var got db.Finding
		s.DB.Preload("Labels").First(&got, f.ID)
		if len(got.Labels) != 0 {
			t.Errorf("PUT %s: labels = %+v, want the blank names ignored and the set cleared", body, got.Labels)
		}
	}

	// A blank name alongside a real one is dropped without taking the real
	// one with it, so this is a trim-and-skip rule and not "any blank clears".
	seed(t)
	if w := apiReq(t, s, "PUT", path, tok, `{"labels":[" ","triage"]}`); w.Code != http.StatusNoContent {
		t.Fatalf("mixed blank and real: status = %d, want 204; body=%s", w.Code, w.Body)
	}
	var got db.Finding
	s.DB.Preload("Labels").First(&got, f.ID)
	if len(got.Labels) != 1 || got.Labels[0].Name != "triage" {
		t.Errorf("labels = %+v, want only triage", got.Labels)
	}
}

func TestAPIListFindingHistory(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, _ := seedFindingForAPI(t, s)
	if err := db.WriteFindingField(s.DB, f.ID, "severity", "Critical", db.SourceAnalyst, ""); err != nil {
		t.Fatalf("seed history: %v", err)
	}

	w := apiReq(t, s, "GET", fmt.Sprintf("/api/findings/%d/history", f.ID), tok, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var rows []map[string]any
	_ = json.NewDecoder(w.Body).Decode(&rows)
	if len(rows) != 1 || rows[0]["Field"] != "severity" {
		t.Errorf("history = %+v, want 1 severity row", rows)
	}
}

func TestSourceFromRequest(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	_, scan := seedRunningScan(t, s)

	mk := func(tok string) *http.Request {
		r := httptest.NewRequest("GET", "/api/findings/1", nil)
		asOperator(r)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}

	// Scan without a SkillID -> analyst.
	if got := sourceForToken(t, s, mk(scan.APIToken)); got != db.SourceAnalyst {
		t.Errorf("no-skill scan source = %q, want analyst", got)
	}

	// With a SkillID -> model_suggested.
	skID := uint(1)
	s.DB.Model(&scan).Update("skill_id", &skID)
	if got := sourceForToken(t, s, mk(scan.APIToken)); got != db.SourceModel {
		t.Errorf("skill scan source = %q, want model_suggested", got)
	}
}

// sourceForToken routes a request through the API auth middleware so the
// scan context is populated, then reports what sourceFromRequest sees.
func sourceForToken(t *testing.T, s *Server, r *http.Request) db.FindingSource {
	t.Helper()
	var got db.FindingSource
	h := s.apiAuth(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = sourceFromRequest(r)
	}))
	h.ServeHTTP(httptest.NewRecorder(), r)
	return got
}

func TestAPIRecordFindingSubmission(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f, tok, otherTok := seedFindingForAPI(t, s)
	path := fmt.Sprintf("/api/findings/%d/submissions", f.ID)
	body := `{"channel":"pvr","endpoint":"https://api.github.com/repos/acme/widget/security-advisories/reports",` +
		`"external_id":"GHSA-abcd-efgh-ijkl","url":"https://github.com/acme/widget/security/advisories/GHSA-abcd-efgh-ijkl",` +
		`"summary":"PVR report GHSA-abcd-efgh-ijkl on acme/widget","actor":"report-upstream",` +
		`"body":"Filed PVR report GHSA-abcd-efgh-ijkl on acme/widget.","request":{"summary":"Command injection","description":"full text"},"response":{"ghsa_id":"GHSA-abcd-efgh-ijkl"}}`

	if w := apiReq(t, s, "POST", path, tok, body); w.Code != http.StatusForbidden {
		t.Fatalf("unscoped scan: status = %d, want 403", w.Code)
	}
	scopeAPITokenToFinding(t, s, tok, f.ID)
	if w := apiReq(t, s, "POST", path, otherTok, body); w.Code != http.StatusForbidden {
		t.Fatalf("cross-repo: status = %d, want 403", w.Code)
	}
	if w := apiReq(t, s, "POST", path, tok, strings.Replace(body, `"pvr"`, `"vince"`, 1)); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("vince channel: status = %d, want 422", w.Code)
	}
	w := apiReq(t, s, "POST", path, tok, body)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d: %s", w.Code, w.Body)
	}
	submissions, err := db.FindingDisclosureSubmissions(s.DB, f.ID, db.DisclosureChannelPVR)
	if err != nil || len(submissions) != 1 || submissions[0].ExternalID != "GHSA-abcd-efgh-ijkl" ||
		!strings.Contains(submissions[0].Request, "full text") || !strings.Contains(submissions[0].Response, "GHSA-abcd-efgh-ijkl") {
		t.Fatalf("submissions = %+v, err = %v", submissions, err)
	}
	var got db.Finding
	s.DB.First(&got, f.ID)
	var refs, comms, events int64
	s.DB.Model(&db.FindingReference{}).Where("finding_id = ? AND tags = ?", f.ID, "ghsa-upstream").Count(&refs)
	s.DB.Model(&db.FindingCommunication{}).Where("finding_id = ? AND channel = ?", f.ID, "ghsa").Count(&comms)
	s.DB.Model(&db.AuditEvent{}).Where("kind = ?", db.AuditEventDisclosurePVRSubmitted).Count(&events)
	if got.Status != db.FindingReported || refs != 1 || comms != 1 || events != 1 {
		t.Fatalf("status=%s refs=%d comms=%d events=%d", got.Status, refs, comms, events)
	}
}
