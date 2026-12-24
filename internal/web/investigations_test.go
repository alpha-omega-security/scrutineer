package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"scrutineer/internal/db"
	"scrutineer/internal/skills"
)

const investigationInput = "Decode may accept an incomplete record. Security impact has not been checked."

func investigationServer(t *testing.T) *Server {
	t.Helper()
	s, done := newTestServer(t)
	t.Cleanup(done)
	parsed, err := skills.ParseFile("../../skills/investigate/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Model != "max" {
		t.Fatalf("investigations must request the strongest model tier, got %q", parsed.Model)
	}
	skill, err := parsed.ToModel("local")
	if err != nil {
		t.Fatal(err)
	}
	skill.Active = true
	if err := s.DB.Create(skill).Error; err != nil {
		t.Fatal(err)
	}
	return s
}

func postInvestigation(s *Server, values url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/investigations", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	asOperator(r)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestInvestigationSubmission(t *testing.T) {
	s := investigationServer(t)
	for _, name := range []string{"triage", "metadata", "revalidate", "security-deep-dive"} {
		s.DB.Create(&db.Skill{Name: name, Active: true, Version: 1})
	}
	for _, ref := range []string{"", "candidate-fix"} {
		response := postInvestigation(s, url.Values{
			"url": {"https://github.com/example/parser/tree/research/wire"},
			"ref": {ref}, "report": {investigationInput},
		})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("submission: %d %s", response.Code, response.Body)
		}
	}
	var scans []db.Scan
	s.DB.Order("id").Find(&scans)
	if len(scans) != 2 {
		t.Fatalf("queued %d scans, want only the two investigations", len(scans))
	}
	for i, scan := range scans {
		if scan.SkillName != investigateSkillName || scan.Status != db.ScanQueued || scan.FindingID != nil || string(scan.ImportPayload) != investigationInput || scan.SubPath != "wire" {
			t.Fatalf("wrong investigation scan: %+v", scan)
		}
		wantRef := []string{"research", "candidate-fix"}[i]
		if scan.Ref != wantRef {
			t.Fatalf("ref = %q, want %q", scan.Ref, wantRef)
		}
	}
	var repoCount, findingCount int64
	s.DB.Model(&db.Repository{}).Count(&repoCount)
	s.DB.Model(&db.Finding{}).Count(&findingCount)
	if repoCount != 1 || findingCount != 0 {
		t.Fatalf("repositories=%d findings=%d", repoCount, findingCount)
	}
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, localReq("POST", fmt.Sprintf("/scans/%d/retry", scans[0].ID)))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d %s", response.Code, response.Body)
	}
	var retried db.Scan
	s.DB.Order("id desc").First(&retried)
	if string(retried.ImportPayload) != investigationInput || retried.Ref != scans[0].Ref || retried.SubPath != scans[0].SubPath {
		t.Fatalf("retry lost investigation input: %+v", retried)
	}
}

func TestInvestigationRejectsInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name, repo, ref, report string
	}{
		{"empty report", "https://github.com/example/parser", "", " \n"},
		{"large report", "https://github.com/example/parser", "", strings.Repeat("x", maxInvestigationBytes+1)},
		{"invalid text", "https://github.com/example/parser", "", string([]byte{0xff})},
		{"invalid repository", "https://", "", investigationInput},
		{"invalid ref", "https://github.com/example/parser", "--help", investigationInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := investigationServer(t)
			response := postInvestigation(s, url.Values{"url": {tc.repo}, "ref": {tc.ref}, "report": {tc.report}})
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status=%d body=%s", response.Code, response.Body)
			}
			var count int64
			s.DB.Model(&db.Scan{}).Count(&count)
			if count != 0 {
				t.Fatal("invalid input queued work")
			}
			s.DB.Model(&db.Repository{}).Count(&count)
			if count != 0 {
				t.Fatal("invalid input created a repository")
			}
		})
	}
}

func TestInvestigationRequiresOperatorAndActiveSkill(t *testing.T) {
	s := investigationServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/investigations", nil)
	r.Host = testHost
	s.Handler().ServeHTTP(w, r)
	if w.Code < 300 {
		t.Fatalf("unauthenticated submission: %d", w.Code)
	}
	s.DB.Model(&db.Skill{}).Where("name = ?", investigateSkillName).Update("active", false)
	w = postInvestigation(s, url.Values{"url": {"https://github.com/example/parser"}, "report": {investigationInput}})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("inactive skill: %d %s", w.Code, w.Body)
	}
}

func TestInvestigationResultWithoutCitedCodeOrPolicy(t *testing.T) {
	// Reports written before the cited-code and policy checks still render.
	report := scanInvestigationReport(db.Scan{SkillName: investigateSkillName,
		Report: `{"notes":"Older report.","assessments":[{"claim":"c","outcome":"inconclusive","evidence":"e"}],"findings":[]}`})
	if report == nil || report.Policy != nil || len(report.CitedCode) != 0 {
		t.Fatalf("older report parsed wrongly: %+v", report)
	}
	var b strings.Builder
	writeInvestigationCitedCode(&b, report.CitedCode)
	writeInvestigationPolicy(&b, report.Policy)
	if b.Len() != 0 {
		t.Fatalf("older report gained empty sections: %q", b.String())
	}
}

func TestInvestigationReportSurvivesMistypedField(t *testing.T) {
	report := scanInvestigationReport(db.Scan{SkillName: investigateSkillName,
		Report: `{"notes":"Kept.","assessments":[{"claim":"c","outcome":"inconclusive","evidence":"e"}],"cited_code":[{"reference":"r","path":"a.go","line":"12-20","status":"found"}]}`})
	if report == nil || report.Notes != "Kept." || len(report.Assessments) != 1 || len(report.CitedCode) != 1 || report.CitedCode[0].Path != "a.go" {
		t.Fatalf("report with a line range lost fields: %+v", report)
	}
}

func TestInvestigationCitedCodeLocations(t *testing.T) {
	for _, tc := range []struct {
		code          investigationCitedCode
		cited, inTree string
	}{
		{investigationCitedCode{Path: "a.go", Line: 3, Status: "found"}, "a.go:3", "a.go:3"},
		{investigationCitedCode{Path: "a.go", Status: "found"}, "a.go", "a.go"},
		{investigationCitedCode{Path: "a.go", Line: 3, Status: "moved", CurrentLine: 9}, "a.go:3", "a.go:9"},
		{investigationCitedCode{Path: "a.go", Line: 3, Status: "moved", CurrentPath: "b.go", CurrentLine: 9}, "a.go:3", "b.go:9"},
		{investigationCitedCode{Path: "a.go", Symbol: "f", Status: "changed", ChangedBy: "abc1234"}, "a.go f", ""},
		{investigationCitedCode{Reference: "ext/foo.c", Status: "not_found"}, "ext/foo.c", ""},
	} {
		if got := tc.code.Cited(); got != tc.cited {
			t.Errorf("Cited() = %q, want %q", got, tc.cited)
		}
		if got := tc.code.CurrentLocation(); got != tc.inTree {
			t.Errorf("CurrentLocation() = %q, want %q", got, tc.inTree)
		}
	}
}

func TestInvestigationPolicyMarkdownStaysLiteral(t *testing.T) {
	var b strings.Builder
	writeInvestigationPolicy(&b, &investigationPolicy{
		Files: []string{"SECURITY.md"}, Outcome: "excluded", Summary: "1. Out of scope",
		Exclusions: []investigationPolicyExclusion{{Statement: "Line one\n\n# Additional result", Source: "SECURITY.md:9", Claim: "*Claim* &lt;script&gt; &amp;"}},
	})
	out := b.String()
	for _, want := range []string{
		`- "Line one \# Additional result" (SECURITY.md:9), concerning: \*Claim\* \&lt;script\&gt; \&amp;`,
		"\n1\\. Out of scope\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestInvestigationCitedCodeDetailStaysInItsRow(t *testing.T) {
	var b strings.Builder
	writeInvestigationCitedCode(&b, []investigationCitedCode{
		{Reference: "a.go", Path: "a.go", Status: "found", Detail: "<input>"},
		{Reference: "b.go", Path: "b.go", Status: "found", Detail: "one\r# injected heading"},
	})
	out := b.String()
	for _, want := range []string{"| \\<input\\> |\n", "| one \\# injected heading |\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestMarkdownCodeCell(t *testing.T) {
	for in, want := range map[string]string{
		"a.go:3":       "`a.go:3`",
		"we`ird.go":    "``we`ird.go``",
		"a``b.go":      "```a``b.go```",
		"`edge.go":     "`` `edge.go ``",
		"pipe|name.go": "`pipe\\|name.go`",
		"two\nlines":   "`two lines`",
	} {
		if got := markdownCodeCell(in); got != want {
			t.Errorf("markdownCodeCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInvestigationResultAndFindingsVisible(t *testing.T) {
	s := investigationServer(t)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/investigations/new"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/investigations"`) {
		t.Fatalf("form: %d %s", w.Code, w.Body)
	}
	postInvestigation(s, url.Values{"url": {"https://github.com/example/parser"}, "report": {investigationInput + " <script>alert(1)</script>"}})
	var scan db.Scan
	s.DB.First(&scan)
	scan.Status = db.ScanDone
	scan.Commit = "abc1234"
	scan.Report = `{"notes":"Checked the parser through its public API.","assessments":[{"claim":"Incomplete record","outcome":"inconclusive","evidence":"Parsing reproduced; consumer impact remains unestablished."}],` +
		`"cited_code":[{"reference":"decode.go:12","path":"decode.go","line":12,"status":"moved","current_line":40,"detail":"The length check now sits later in the file."},` +
		`{"reference":"legacy.go readRecord","path":"legacy.go","symbol":"readRecord","status":"changed","changed_by":"9f3c2ab","detail":"The quoted loop was rewritten."}],` +
		`"policy":{"files":["SECURITY.md"],"outcome":"may_be_excluded","summary":"Resource exhaustion may be out of scope.","exclusions":[{"statement":"Memory exhaustion from large inputs is not a vulnerability.","source":"SECURITY.md:9","claim":"Incomplete record"}]},"findings":[]}`
	s.DB.Save(&scan)
	for _, suffix := range []string{"", "/report.md"} {
		w = httptest.NewRecorder()
		s.Handler().ServeHTTP(w, localReq("GET", fmt.Sprintf("/scans/%d%s", scan.ID, suffix)))
		for _, want := range []string{"inconclusive", "consumer impact remains unestablished",
			"Code cited by the report", "decode.go:40", "Moved", "9f3c2ab", "Security policy", "May be excluded", "SECURITY.md:9"} {
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
				t.Fatalf("result %s missing %q: %d %s", suffix, want, w.Code, w.Body)
			}
		}
		if strings.Contains(w.Body.String(), "<script>alert(1)</script>") {
			t.Fatal("submitted text rendered as executable HTML")
		}
	}
	finding := db.Finding{RepositoryID: scan.RepositoryID, ScanID: scan.ID, Title: "Confirmed consumer impact", Status: db.FindingNew, Severity: "Low"}
	s.DB.Create(&finding)
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq("GET", "/findings"))
	if !strings.Contains(w.Body.String(), finding.Title) {
		t.Fatal("investigation finding missing from default findings list")
	}
}
