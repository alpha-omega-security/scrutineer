package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

func assessmentForm(scanID uint, fingerprint, verdict, note string) url.Values {
	return url.Values{"scan_id": {fmt.Sprint(scanID)}, "fingerprint": {fingerprint}, "verdict": {verdict}, "note": {note}}
}

// productionCounts sums the rows an assessment must never write. Skill
// feedback is read from finding_reviews, so the review count covers it.
func productionCounts(t *testing.T, s *Server) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	for name, q := range map[string]any{"reviews": &db.FindingReview{}, "notes": &db.FindingNote{}, "history": &db.FindingHistory{}} {
		var n int64
		if err := s.DB.Model(q).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		out[name] = n
	}
	var queued int64
	if err := s.DB.Model(&db.Scan{}).Where("status = ?", db.ScanQueued).Count(&queued).Error; err != nil {
		t.Fatal(err)
	}
	out["queued"] = queued
	return out
}

func TestCandidateAssessmentCreate_upsertsWithoutProductionWrites(t *testing.T) {
	p := newComparePair(t)
	fpC := p.fingerprints(t, compareCandidateReport)[1]
	before := productionCounts(t, p.s)

	for _, verdict := range []string{"false_positive", "true_positive"} {
		if w := postForm(t, p.s, "/experiments/assessments", assessmentForm(p.candidate.ID, fpC, verdict, verdict+" note")); w.Code != http.StatusSeeOther {
			t.Fatalf("%s: status %d: %s", verdict, w.Code, w.Body)
		}
	}

	var rows []db.CandidateAssessment
	if err := p.s.DB.Where("repository_id = ?", p.repo.ID).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Fingerprint != fpC || rows[0].Verdict != "true_positive" ||
		rows[0].Note != "true_positive note" || rows[0].ScanID != p.candidate.ID {
		t.Errorf("assessments = %+v, want one replaced true_positive row for C", rows)
	}
	if after := productionCounts(t, p.s); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("production rows changed: before %v, after %v", before, after)
	}
}

func TestCandidateAssessmentCreate_refusals(t *testing.T) {
	p := newComparePair(t)
	fpA := p.fingerprints(t, compareBaselineReport)[0]
	fpC, fpG := p.fingerprints(t, compareCandidateReport)[1], p.fingerprints(t, compareCandidateReport)[3]
	p.create(t, &db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "G", Fingerprint: fpG})

	for _, tt := range []struct {
		name string
		form url.Values
		want int
		msg  string
	}{
		{"unknown verdict", assessmentForm(p.candidate.ID, fpC, "maybe", ""), http.StatusBadRequest, "verdict must be"},
		{"production scan", assessmentForm(p.baseline.ID, fpC, "true_positive", ""), http.StatusNotFound, "page not found"},
		{"fingerprint not reported", assessmentForm(p.candidate.ID, "absent", "true_positive", ""), http.StatusNotFound, "only the candidate reported"},
		{"fingerprint the baseline also reports", assessmentForm(p.candidate.ID, fpA, "true_positive", ""), http.StatusNotFound, "only the candidate reported"},
		{"fingerprint with a finding", assessmentForm(p.candidate.ID, fpG, "true_positive", ""), http.StatusConflict, "assess it on the finding page"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if w := postForm(t, p.s, "/experiments/assessments", tt.form); w.Code != tt.want || !strings.Contains(w.Body.String(), tt.msg) {
				t.Errorf("got %d %q, want %d %q", w.Code, w.Body, tt.want, tt.msg)
			}
		})
	}
	t.Run("not an operator", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/experiments/assessments", strings.NewReader(assessmentForm(p.candidate.ID, fpC, "true_positive", "").Encode()))
		r.Host = testHost
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if w := serve(p.s, r); w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", w.Code)
		}
	})
	var n int64
	if err := p.s.DB.Model(&db.CandidateAssessment{}).Count(&n).Error; err != nil || n != 0 {
		t.Errorf("assessments = %d (%v), want none after refusals", n, err)
	}
}

func TestExperimentsPage_rendersComparisons(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		s, done := newTestServer(t)
		defer done()
		if body := pageBody(t, s, "/experiments"); !strings.Contains(body, "No experiments") {
			t.Error("empty page lacks the empty state")
		}
	})

	p := newComparePair(t)
	p.set(t, p.candidate.ID, map[string]any{"commit": strings.Repeat("f", 40)})
	retired := db.Scan{RepositoryID: p.repo.ID, Kind: worker.JobSkill, Status: db.ScanFailed, SkillID: &p.skill.ID,
		SkillName: p.skill.Name, CandidateExperiment: "retired", CandidateOfScanID: &p.baseline.ID, CandidateConfigSHA256: "old"}
	p.create(t, &retired)

	body := pageBody(t, p.s, "/experiments")
	for _, want := range []string{candidateTestName, "retired", "not comparable: commit", "unavailable: no complete attempt",
		"unavailable: no comparable pair</td>", "unavailable: no comparable pair priced on both sides"} {
		if !strings.Contains(body, want) {
			t.Errorf("experiments page lacks %q", want)
		}
	}
	if n := strings.Count(body, "removed"); n != 1 {
		t.Errorf("removed appears %d times, want once for the unconfigured experiment", n)
	}

	p.create(t, &db.CandidateAssessment{RepositoryID: p.repo.ID, Fingerprint: p.fingerprints(t, compareCandidateReport)[1],
		Verdict: "uncertain", Note: "needs a repro", By: "ana", ScanID: p.candidate.ID})
	body = pageBody(t, p.s, fmt.Sprintf("/scans/%d", p.candidate.ID))
	for _, want := range []string{"Not comparable, so left out of the experiment totals: commit.", "unavailable: not recorded", "Only the candidate (4)", "Assess",
		"needs a repro</div>", "by ana", `<option value="uncertain" selected>`, `value="needs a repro"`} {
		if !strings.Contains(body, want) {
			t.Errorf("candidate scan page lacks %q", want)
		}
	}
	if strings.Contains(body, `value="ana"`) {
		t.Error("the author input should open empty")
	}
	if n := strings.Count(body, `name="fingerprint"`); n != 4 {
		t.Errorf("%d Assess forms, want one per candidate-only row", n)
	}
}

func decisionForm(exp worker.CandidateExperiment, decision string) url.Values {
	return url.Values{"experiment": {exp.Name}, "config_sha256": {exp.ConfigSHA256}, "decision": {decision}}
}

func withConfig(exp worker.CandidateExperiment) worker.CandidateExperiment {
	exp.ConfigSHA256 = worker.CandidateConfigSHA256(exp)
	return exp
}

func TestCandidateDecisionCreate_appliesOnlyModelOnlyAdoptions(t *testing.T) {
	for _, tt := range []struct {
		name, decision, effort, prompt string
		setsModel                      bool
		wantApplied                    string
		wantVersion                    int
	}{
		{name: "adopt model only", decision: "adopt", setsModel: true, wantApplied: "sets the candidate-audit model to ", wantVersion: 2},
		{name: "adopt model and effort", decision: "adopt", effort: "max", wantApplied: "applies nothing: set model ", wantVersion: 1},
		{name: "adopt prompt", decision: "adopt", prompt: "p", wantApplied: "the prompt in the candidate-audit skill", wantVersion: 1},
		{name: "reject", decision: "reject", wantVersion: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			f := newCandidateFixture(t, s)
			exp := f.exp
			exp.Effort, exp.Prompt, exp.PromptSHA256 = tt.effort, tt.prompt, tt.prompt
			f.setExperiment(s, withConfig(exp))

			if w := postForm(t, s, "/experiments/decisions", decisionForm(f.exp, tt.decision)); w.Code != http.StatusSeeOther {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}

			var skill db.Skill
			if err := s.DB.First(&skill, f.skill.ID).Error; err != nil {
				t.Fatal(err)
			}
			wantModel := ""
			if tt.setsModel {
				wantModel = f.exp.Model
			}
			if skill.Model != wantModel || skill.Version != tt.wantVersion {
				t.Errorf("skill model %q version %d, want %q version %d", skill.Model, skill.Version, wantModel, tt.wantVersion)
			}
			var rows []db.CandidateDecision
			if err := s.DB.Find(&rows).Error; err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].Experiment != f.exp.Name || rows[0].ConfigSHA256 != f.exp.ConfigSHA256 || rows[0].Decision != tt.decision {
				t.Fatalf("decisions = %+v, want one %s on the current configuration", rows, tt.decision)
			}
			if tt.wantApplied == "" && rows[0].Applied != "" || !strings.Contains(rows[0].Applied, tt.wantApplied) {
				t.Errorf("applied = %q, want it to contain %q", rows[0].Applied, tt.wantApplied)
			}
		})
	}
}

func TestCandidateDecisionCreate_refusals(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	exp := f.exp
	exp.Effort = ""
	f.setExperiment(s, withConfig(exp))
	stale, unknown := f.exp, f.exp
	stale.ConfigSHA256, unknown.Name = "old", "absent"

	for _, tt := range []struct {
		name string
		form url.Values
		want int
		msg  string
	}{
		{"no decision", decisionForm(f.exp, ""), http.StatusBadRequest, "decision must be adopt or reject"},
		{"unknown decision", decisionForm(f.exp, "maybe"), http.StatusBadRequest, "decision must be adopt or reject"},
		{"unknown experiment", decisionForm(unknown, "adopt"), http.StatusNotFound, "not configured"},
		{"stale configuration", decisionForm(stale, "adopt"), http.StatusConflict, "configuration changed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if w := postForm(t, s, "/experiments/decisions", tt.form); w.Code != tt.want || !strings.Contains(w.Body.String(), tt.msg) {
				t.Errorf("got %d %q, want %d %q", w.Code, w.Body, tt.want, tt.msg)
			}
		})
	}
	t.Run("not an operator", func(t *testing.T) {
		r := httptest.NewRequest("POST", "/experiments/decisions", strings.NewReader(decisionForm(f.exp, "adopt").Encode()))
		r.Host = testHost
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if w := serve(s, r); w.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", w.Code)
		}
	})
	t.Run("skill deleted", func(t *testing.T) {
		if err := s.DB.Delete(&f.skill).Error; err != nil {
			t.Fatal(err)
		}
		if w := postForm(t, s, "/experiments/decisions", decisionForm(f.exp, "adopt")); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no longer exists") {
			t.Errorf("got %d %q, want 409 naming the missing skill", w.Code, w.Body)
		}
	})
	var n int64
	if err := s.DB.Model(&db.CandidateDecision{}).Count(&n).Error; err != nil || n != 0 {
		t.Errorf("decisions = %d (%v), want none after refusals", n, err)
	}
}

func TestExperimentsPage_offersDecisionOnCurrentConfiguration(t *testing.T) {
	p := newComparePair(t)
	p.create(t, &db.CandidateDecision{Experiment: candidateTestName, ConfigSHA256: "0ld0ld0ld0ld", Decision: "reject"},
		&db.Scan{RepositoryID: p.repo.ID, Kind: worker.JobSkill, Status: db.ScanFailed, SkillID: &p.skill.ID,
			SkillName: p.skill.Name, CandidateExperiment: "retired", CandidateOfScanID: &p.baseline.ID, CandidateConfigSHA256: "old"},
		&db.CandidateDecision{Experiment: "retired", ConfigSHA256: "old", Decision: "adopt", Applied: "sets retired model"},
		&db.CandidateDecision{Experiment: "unsampled", ConfigSHA256: "never", Decision: "reject"})

	adoption := "applies nothing: set model " + p.exp.Model + " on the candidate-audit skill, effort max in Settings by hand."
	body := pageBody(t, p.s, "/experiments")
	for want, n := range map[string]int{
		`action="/experiments/decisions"`:                                2,
		`name="config_sha256" value="` + p.exp.ConfigSHA256 + `"`:        2,
		"adopting " + adoption + "</span>":                               1,
		"This " + adoption + `"`:                                         1,
		"reject configuration <code>0ld0ld0ld0ld</code></li>":            1,
		"adopt configuration <code>old</code> · sets retired model</li>": 1,
		"reject configuration <code>never</code></li>":                   1,
		"removed</span>": 2,
	} {
		if got := strings.Count(body, want); got != n {
			t.Errorf("experiments page has %q %d times, want %d", want, got, n)
		}
	}
}
