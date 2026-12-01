package web

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

const candidateGateRefusal = "candidate scans may only read repository context"

// candidateAPIFixture holds, in id order: a production scan of the trialled
// skill, a threat-model scan, the baseline, a later threat-model scan and the
// running candidate whose token the test uses.
type candidateAPIFixture struct {
	*candidateFixture
	priorSameSkill, threatModel, laterThreatModel, candidate db.Scan
	visibleFinding, sameSkillFinding, laterFinding           db.Finding
}

func newCandidateAPIFixture(t *testing.T, s *Server) *candidateAPIFixture {
	t.Helper()
	f := &candidateAPIFixture{candidateFixture: newCandidateFixture(t, s)}
	f.priorSameSkill = f.baseline
	create := func(v any) {
		t.Helper()
		if err := s.DB.Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	threatModel := func() db.Scan {
		sc := db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: db.ScanDone,
			SkillName: threatModelSkillName, Commit: candidateTestCommit}
		create(&sc)
		return sc
	}
	f.threatModel = threatModel()
	baseline := f.priorSameSkill
	baseline.ID = 0
	create(&baseline)
	f.baseline = baseline
	f.laterThreatModel = threatModel()
	f.candidate = db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: db.ScanRunning,
		SkillID: &f.skill.ID, SkillName: f.skill.Name, Ref: candidateTestCommit, Model: f.exp.Model,
		APIToken: "tok-candidate", StartedAt: new(time.Now()), CandidateExperiment: f.exp.Name,
		CandidateOfScanID: &f.baseline.ID, CandidateConfigSHA256: f.exp.ConfigSHA256}
	create(&f.candidate)
	finding := func(scan db.Scan, title string) db.Finding {
		fd := db.Finding{ScanID: scan.ID, RepositoryID: f.repo.ID, FindingID: "F1", Title: title,
			Severity: "High", Status: db.FindingNew, Location: "a.go:1", Trace: "trace"}
		create(&fd)
		return fd
	}
	f.visibleFinding = finding(f.threatModel, "from the threat model")
	f.sameSkillFinding = finding(f.priorSameSkill, "from the trialled skill")
	f.laterFinding = finding(f.laterThreatModel, "after the baseline")
	if err := s.DB.Model(&f.repo).Update("ecosystems_repo_data", `{}`).Error; err != nil {
		t.Fatal(err)
	}
	return f
}

func candidateAPIRowCounts(t *testing.T, s *Server) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	for name, model := range map[string]any{"findings": &db.Finding{}, "notes": &db.FindingNote{},
		"history": &db.FindingHistory{}, "scans": &db.Scan{}} {
		var n int64
		if err := s.DB.Model(model).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		out[name] = n
	}
	return out
}

func decodeAPIIDs(t *testing.T, w *httptest.ResponseRecorder) []uint {
	t.Helper()
	var rows []struct {
		ID uint `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode %d %s: %v", w.Code, w.Body, err)
	}
	ids := make([]uint, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	return ids
}

func TestCandidateAPI_tokenReachesOnlyTheAllowlist(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateAPIFixture(t, s)
	tok := f.candidate.APIToken
	repoPath := fmt.Sprintf("/api/repositories/%d", f.repo.ID)
	findingPath := fmt.Sprintf("/api/findings/%d", f.visibleFinding.ID)
	before := candidateAPIRowCounts(t, s)

	for _, c := range []struct{ method, path, body, want string }{
		{"PATCH", findingPath, `{"fields":{"status":"rejected"},"by":"agent"}`, candidateGateRefusal},
		{"POST", findingPath + "/notes", `{"body":"note","by":"agent"}`, candidateGateRefusal},
		{"POST", findingPath + "/communications", `{"channel":"email","direction":"outbound","actor":"agent","body":"hi"}`, candidateGateRefusal},
		{"POST", findingPath + "/references", `{"url":"https://example.com/ref"}`, candidateGateRefusal},
		{"POST", findingPath + "/submissions", `{}`, candidateGateRefusal},
		{"PUT", findingPath + "/labels", `{"labels":["x"]}`, candidateGateRefusal},
		{"POST", repoPath + "/skills/" + candidateTestSkill + "/run", `{}`, candidateGateRefusal},
		{"POST", findingPath + "/skills/" + candidateTestSkill + "/run", `{}`, candidateGateRefusal},
		{"PATCH", repoPath, `{"fork":"owner/fork"}`, candidateGateRefusal},
		{"GET", repoPath + "/expected", "", candidateGateRefusal},
		{"GET", findingPath, "", candidateGateRefusal},
		{"GET", findingPath + "/notes", "", candidateGateRefusal},
		{"GET", findingPath + "/observations", "", candidateGateRefusal},
		{"GET", findingPath + "/reviews", "", candidateGateRefusal},
		{"GET", findingPath + "/communications", "", candidateGateRefusal},
		{"GET", findingPath + "/references", "", candidateGateRefusal},
		{"GET", findingPath + "/history", "", candidateGateRefusal},
		{"GET", "/api/no-such-route", "", candidateGateRefusal},
		{"DELETE", repoPath, "", candidateGateRefusal},
		{"POST", fmt.Sprintf("/api/scans/%d/validate-report", f.baseline.ID), `{}`, "scan may only validate its own report"},
	} {
		w := apiReq(t, s, c.method, c.path, tok, c.body)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s %s = %d %s, want 403 %q", c.method, c.path, w.Code, w.Body, c.want)
		}
	}

	for _, path := range []string{repoPath, repoPath + "/packages", repoPath + "/advisories", repoPath + "/dependents",
		repoPath + "/maintainers", repoPath + "/dependencies", repoPath + "/alternatives",
		repoPath + "/ecosystems/repo/raw", repoPath + "/dependency-findings", repoPath + "/scans",
		repoPath + "/findings", "/api/skills", "/api/cnas", fmt.Sprintf("/api/scans/%d", f.threatModel.ID)} {
		if w := apiReq(t, s, "GET", path, tok, ""); w.Code != http.StatusOK {
			t.Errorf("GET %s = %d %s, want 200", path, w.Code, w.Body)
		}
	}
	if w := apiReq(t, s, "POST", fmt.Sprintf("/api/scans/%d/validate-report", f.candidate.ID), tok, `{}`); w.Code != http.StatusOK {
		t.Errorf("own validate-report = %d %s, want 200", w.Code, w.Body)
	}
	stream := `{"id":"F9","title":"streamed bug","severity":"High","location":"main.go:10","trace":"User input reaches exec via handler.Run without quoting."}`
	if w := apiReq(t, s, "POST", repoPath+"/findings", tok, stream); w.Code != http.StatusCreated {
		t.Errorf("stream POST = %d %s, want 201", w.Code, w.Body)
	}

	if after := candidateAPIRowCounts(t, s); !maps.Equal(before, after) {
		t.Errorf("row counts moved from %v to %v", before, after)
	}
}

func TestCandidateAPI_asOfView(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateAPIFixture(t, s)
	tok := f.candidate.APIToken

	for name, c := range map[string]struct {
		id   uint
		want int
	}{
		"prior threat model": {f.threatModel.ID, http.StatusOK},
		"baseline":           {f.baseline.ID, http.StatusNotFound},
		"prior same skill":   {f.priorSameSkill.ID, http.StatusNotFound},
		"after the baseline": {f.laterThreatModel.ID, http.StatusNotFound},
		"itself":             {f.candidate.ID, http.StatusNotFound},
	} {
		if w := apiReq(t, s, "GET", fmt.Sprintf("/api/scans/%d", c.id), tok, ""); w.Code != c.want {
			t.Errorf("GET scan %s = %d %s, want %d", name, w.Code, w.Body, c.want)
		}
	}

	scans := apiReq(t, s, "GET", fmt.Sprintf("/api/repositories/%d/scans", f.repo.ID), tok, "")
	if got := decodeAPIIDs(t, scans); !slices.Equal(got, []uint{f.threatModel.ID}) {
		t.Errorf("scan list = %v, want only the prior threat model %d", got, f.threatModel.ID)
	}
	findings := apiReq(t, s, "GET", fmt.Sprintf("/api/repositories/%d/findings", f.repo.ID), tok, "")
	if got := decodeAPIIDs(t, findings); !slices.Equal(got, []uint{f.visibleFinding.ID}) {
		t.Errorf("finding list = %v, want only %d (same skill %d, later %d hidden)",
			got, f.visibleFinding.ID, f.sameSkillFinding.ID, f.laterFinding.ID)
	}
	filtered := apiReq(t, s, "GET", fmt.Sprintf("/api/repositories/%d/findings?skill=%s", f.repo.ID, candidateTestSkill), tok, "")
	if got := decodeAPIIDs(t, filtered); len(got) != 0 {
		t.Errorf("finding list filtered on the trialled skill = %v, want none", got)
	}
}

func TestCandidateAPI_productionTokenNeverSeesCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	candidate := f.createCandidate(t, s, db.ScanRunning, f.exp.ConfigSHA256, nil)
	caller := db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: db.ScanRunning,
		Model: "fake", APIToken: "tok-production", StartedAt: new(time.Now())}
	if err := s.DB.Create(&caller).Error; err != nil {
		t.Fatal(err)
	}
	tok := caller.APIToken

	scans := apiReq(t, s, "GET", fmt.Sprintf("/api/repositories/%d/scans", f.repo.ID), tok, "")
	if got := decodeAPIIDs(t, scans); !slices.Equal(got, []uint{caller.ID, f.baseline.ID}) {
		t.Errorf("scan list = %v, want the caller %d and the baseline %d only", got, caller.ID, f.baseline.ID)
	}
	if w := apiReq(t, s, "GET", fmt.Sprintf("/api/scans/%d", candidate.ID), tok, ""); w.Code != http.StatusNotFound {
		t.Errorf("GET candidate = %d, want 404", w.Code)
	}
	if w := apiReq(t, s, "GET", fmt.Sprintf("/api/scans/%d", f.baseline.ID), tok, ""); w.Code != http.StatusOK {
		t.Errorf("GET baseline = %d %s, want 200", w.Code, w.Body)
	}
}

func TestCandidateAPI_runSkillIgnoresInFlightCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	f.createCandidate(t, s, db.ScanRunning, f.exp.ConfigSHA256, nil)
	caller := db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: db.ScanRunning,
		Model: "fake", APIToken: "tok-production", StartedAt: new(time.Now())}
	if err := s.DB.Create(&caller).Error; err != nil {
		t.Fatal(err)
	}
	run := func(skill string) *httptest.ResponseRecorder {
		return apiReq(t, s, "POST", fmt.Sprintf("/api/repositories/%d/skills/%s/run", f.repo.ID, skill),
			caller.APIToken, `{"sub_path":"`+f.baseline.SubPath+`"}`)
	}

	if w := run(f.skill.Name); w.Code != http.StatusCreated {
		t.Fatalf("run beside a same-skill candidate = %d %s, want 201", w.Code, w.Body)
	}
	if w := run(f.skill.Name); w.Code != http.StatusConflict {
		t.Errorf("run beside the production scan just queued = %d %s, want 409", w.Code, w.Body)
	}

	// Production open scans are now the caller and the queued run, the candidate a third.
	s.MaxAgentAPIOpenScansPerRepository = 3
	for _, name := range []string{"second-audit", "third-audit"} {
		if err := s.DB.Create(&db.Skill{Name: name, Description: "d", Body: "b", OutputFile: "report.json",
			Version: 1, Active: true, Source: "ui"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if w := run("second-audit"); w.Code != http.StatusCreated {
		t.Fatalf("run with the cap counting only production scans = %d %s, want 201", w.Code, w.Body)
	}
	if w := run("third-audit"); w.Code != http.StatusTooManyRequests {
		t.Errorf("run at the production cap = %d %s, want 429", w.Code, w.Body)
	}
}
