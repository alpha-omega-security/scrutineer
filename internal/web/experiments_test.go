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
