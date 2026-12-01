package web

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

const (
	compareBaselineReport = `{"findings":[
		{"id":"A","title":"Stored XSS","severity":"High","cwe":"CWE-79","location":"web/view.go:10"},
		{"id":"B","title":"SQL injection","severity":"High","cwe":"CWE-89","location":"db/users.go:5"},
		{"id":"D","title":"Command injection","severity":"High","cwe":"CWE-78","location":"cmd/run.go:9"}]}`
	compareCandidateReport = `{"findings":[
		{"id":"A","title":"Stored XSS","severity":"Critical","cwe":"CWE-79","location":"web/view.go:10"},
		{"id":"C","title":"Path traversal","severity":"Medium","cwe":"CWE-22","location":"web/files.go:20"},
		{"id":"E","title":"Open redirect","severity":"Low","cwe":"CWE-601","location":"web/login.go:7"},
		{"id":"G","title":"Weak hash","severity":"Low","cwe":"CWE-328","location":"auth/hash.go:3"},
		{"id":"H","title":"Verbose errors","severity":"Low","cwe":"CWE-209","location":"web/errors.go:4"}]}`
)

type comparePair struct {
	*candidateFixture
	s         *Server
	candidate db.Scan
}

// newComparePair seeds a done baseline and a done root candidate that agree on
// every comparability input and cost one priced, timed run each.
func newComparePair(t *testing.T) *comparePair {
	t.Helper()
	s, done := newTestServer(t)
	t.Cleanup(done)
	f := newCandidateFixture(t, s)
	p := &comparePair{candidateFixture: f, s: s, candidate: f.createCandidate(t, s, db.ScanDone, f.exp.ConfigSHA256, nil)}
	p.set(t, f.baseline.ID, completeRun(compareBaselineReport))
	p.set(t, p.candidate.ID, completeRun(compareCandidateReport))
	return p
}

func completeRun(report string) map[string]any {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return map[string]any{"status": db.ScanDone, "commit": candidateTestCommit, "report": report, "cost_usd": 1.0,
		"input_tokens": 10, "output_tokens": 5, "turns": 3, "started_at": start, "finished_at": start.Add(time.Minute),
		"staged_threat_model_sha256": "model", "recipe": `{"scan_config_sha256":"config"}`, "skill_version": 1,
		"skills_repo_sha": "skills"}
}

func (p *comparePair) set(t *testing.T, id uint, cols map[string]any) {
	t.Helper()
	if err := p.s.DB.Model(&db.Scan{}).Where("id = ?", id).Updates(cols).Error; err != nil {
		t.Fatal(err)
	}
}

func (p *comparePair) compare(t *testing.T) candidateComparison {
	t.Helper()
	c, err := buildCandidateComparison(p.s.DB, p.candidate)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (p *comparePair) fingerprints(t *testing.T, report string) []string {
	t.Helper()
	findings, err := worker.ReportFindings(&p.skill, &p.baseline, report)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range findings {
		out = append(out, f.Fingerprint)
	}
	return out
}

func (p *comparePair) create(t *testing.T, rows ...any) {
	t.Helper()
	for _, row := range rows {
		if err := p.s.DB.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func rowVerdicts(rows []pairRow) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		out[r.Fingerprint] = r.Verdict
	}
	return out
}

func TestCandidateComparison_bucketsReportFingerprintsWithVerdicts(t *testing.T) {
	p := newComparePair(t)
	base, cand := p.fingerprints(t, compareBaselineReport), p.fingerprints(t, compareCandidateReport)
	fpA, fpB, fpD, fpC, fpE, fpG, fpH := base[0], base[1], base[2], cand[1], cand[2], cand[3], cand[4]
	findingA := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "A", Fingerprint: fpA}
	findingB := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "B", Fingerprint: fpB}
	findingD := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "D", Fingerprint: fpD}
	findingG := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "G from another scan", Fingerprint: fpG}
	retracted := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "streamed then retracted", Fingerprint: "retracted"}
	p.create(t, &findingA, &findingB, &findingD, &findingG, &retracted)
	p.create(t,
		&db.FindingReview{FindingID: findingA.ID, Verdict: "true_positive"},
		&db.FindingNote{FindingID: findingA.ID, Body: "seen"},
		&db.FindingNote{FindingID: findingG.ID, Body: "not the baseline's"},
		&db.FindingVerification{FindingID: findingB.ID, ScanID: p.baseline.ID, Status: "confirmed", Report: "{}"},
		&db.FindingVerification{FindingID: findingD.ID, ScanID: p.baseline.ID, Status: "confirmed", Report: "{}"},
		&db.FindingReview{FindingID: findingD.ID, Verdict: "false_positive"},
		&db.FindingHistory{FindingID: findingB.ID, Field: "status", Source: db.SourceAnalyst},
		&db.FindingHistory{FindingID: findingB.ID, Field: "severity", Source: db.SourceModel},
		&db.FindingObservation{FindingID: retracted.ID, ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Severity: "High"},
		&db.CandidateAssessment{RepositoryID: p.repo.ID, Fingerprint: fpC, Verdict: "false_positive", Note: "test fixture", By: "ana", ScanID: p.candidate.ID},
		&db.CandidateAssessment{RepositoryID: p.repo.ID, Fingerprint: fpE, Verdict: "true_positive", ScanID: p.candidate.ID},
		&db.CandidateAssessment{RepositoryID: p.repo.ID, Fingerprint: fpH, Verdict: "uncertain", ScanID: p.candidate.ID},
	)

	c := p.compare(t)

	got := [3]map[string]string{rowVerdicts(c.Both), rowVerdicts(c.BaselineOnly), rowVerdicts(c.CandidateOnly)}
	if want := [3]map[string]string{{fpA: verdictConfirmed}, {fpB: verdictConfirmed, fpD: verdictFalsePositive},
		{fpC: verdictFalsePositive, fpE: verdictConfirmed, fpG: verdictUnassessed, fpH: "uncertain"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("both / baseline only / candidate only verdicts = %v, want %v", got, want)
	}
	if !c.Both[0].SeverityDiffers || *c.Both[0].CanonicalID != findingA.ID {
		t.Errorf("both = %+v, want differing severity and A's canonical id", c.Both[0])
	}
	if a := c.CandidateOnly[0].Assessment; a == nil || a.Note != "test fixture" || a.By != "ana" {
		t.Errorf("C's assessment = %+v, want its note and author", a)
	}
	if c.Effort[0] != (Measure{Value: 4, OK: true}) || c.Effort[1] != (Measure{Value: 3, OK: true}) {
		t.Errorf("effort = %+v, want 4 analyst actions on the baseline's findings and 3 assessments", c.Effort)
	}

	totals, err := experimentTotals(p.s.DB, p.exp.Name)
	if err != nil {
		t.Fatal(err)
	}
	want := experimentTotal{ConfigSHA256: p.exp.ConfigSHA256, Runs: 1, Comparable: 1, AdditionalConfirmed: 1, MissedConfirmed: 1,
		Unassessed: 1, FalsePositives: [2]int{1, 1}, Priced: 1, Cost: [2]float64{1, 1}, Tokens: [2]float64{15, 15}, Seconds: [2]float64{60, 60}}
	if len(totals) != 1 || len(totals[0].Latest) != 1 || totals[0].Latest[0].Candidate.ID != p.candidate.ID {
		t.Fatalf("totals = %+v, want one group listing the candidate", totals)
	}
	total := totals[0]
	total.Latest = nil
	if !reflect.DeepEqual(total, want) {
		t.Errorf("totals = %+v, want %+v", total, want)
	}
}

func TestCandidateComparison_unavailableMeasures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, p *comparePair)
		check func(t *testing.T, p *comparePair, c candidateComparison)
	}{
		{"unpriced attempt", func(t *testing.T, p *comparePair) {
			p.set(t, p.candidate.ID, map[string]any{"cost_usd": 0})
		}, func(t *testing.T, _ *comparePair, c candidateComparison) {
			if c.Cost[1] != unavailable("unpriced run") || !c.Cost[0].OK {
				t.Errorf("cost = %+v, want the candidate side unpriced", c.Cost)
			}
		}},
		{"missing finish time", func(t *testing.T, p *comparePair) {
			p.set(t, p.candidate.ID, map[string]any{"finished_at": nil})
		}, func(t *testing.T, _ *comparePair, c candidateComparison) {
			if c.Seconds[1] != unavailable("missing timestamp") || !c.Cost[1].OK {
				t.Errorf("seconds = %+v cost %+v, want only the duration unavailable", c.Seconds, c.Cost)
			}
		}},
		{"retry cancelled before it started", func(t *testing.T, p *comparePair) {
			retry := p.createCandidate(t, p.s, db.ScanCancelled, p.exp.ConfigSHA256, &p.candidate.ID)
			p.set(t, retry.ID, map[string]any{"finished_at": time.Now()})
		}, func(t *testing.T, _ *comparePair, c candidateComparison) {
			if c.Seconds[1] != (Measure{Value: 60, OK: true}) || c.FailedAttempts != 1 {
				t.Errorf("seconds = %+v failed %d, want the first attempt's minute and one failure", c.Seconds[1], c.FailedAttempts)
			}
		}},
		{"attempt still running", func(t *testing.T, p *comparePair) {
			p.set(t, p.candidate.ID, map[string]any{"status": db.ScanRunning})
		}, func(t *testing.T, _ *comparePair, c candidateComparison) {
			if c.Cost[1] != unavailable("attempt not finished") {
				t.Errorf("cost = %+v, want unavailable", c.Cost[1])
			}
		}},
		{"cost capped only", func(t *testing.T, p *comparePair) {
			p.set(t, p.candidate.ID, map[string]any{"cost_capped": true})
		}, func(t *testing.T, _ *comparePair, c candidateComparison) {
			if c.Measured != nil || c.FindingsWhy != "no complete attempt" || c.Comparable() || c.Effort[1].OK {
				t.Errorf("measured %v findings %q, want no complete attempt", c.Measured, c.FindingsWhy)
			}
		}},
		{"baseline deleted", func(t *testing.T, p *comparePair) {
			if err := p.s.DB.Delete(&db.Scan{}, p.baseline.ID).Error; err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, _ *comparePair, c candidateComparison) {
			if c.Baseline != nil || c.Cost[0] != unavailable("baseline deleted") || c.FindingsWhy != "baseline deleted" || !c.Cost[1].OK {
				t.Errorf("baseline %v cost %+v findings %q, want the baseline side unavailable", c.Baseline, c.Cost, c.FindingsWhy)
			}
		}},
		{"candidate report unparseable", func(t *testing.T, p *comparePair) {
			p.set(t, p.candidate.ID, map[string]any{"report": "not json"})
		}, func(t *testing.T, _ *comparePair, c candidateComparison) {
			if c.FindingsWhy != "candidate report does not parse with the current skill schema" || len(c.CandidateOnly) != 0 || c.Effort[0].OK {
				t.Errorf("findings %q rows %+v, want the candidate side unavailable", c.FindingsWhy, c.CandidateOnly)
			}
		}},
		{"failed attempt then done retry", func(t *testing.T, p *comparePair) {
			p.set(t, p.candidate.ID, map[string]any{"status": db.ScanFailed})
			retry := p.createCandidate(t, p.s, db.ScanDone, p.exp.ConfigSHA256, &p.candidate.ID)
			p.set(t, retry.ID, completeRun(compareCandidateReport))
		}, func(t *testing.T, p *comparePair, c candidateComparison) {
			if c.FailedAttempts != 1 || c.Cost[1] != (Measure{Value: 2, OK: true}) || c.Measured == nil || c.Measured.ID == p.candidate.ID {
				t.Errorf("failed %d cost %+v measured %v, want 1 failure, both attempts' cost and the retry measured",
					c.FailedAttempts, c.Cost[1], c.Measured)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newComparePair(t)
			tc.setup(t, p)
			tc.check(t, p, p.compare(t))
		})
	}
}

func TestCandidateComparison_comparability(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		candidate               map[string]any
		mismatches, unavailable []string
	}{
		{"staged threat model", map[string]any{"staged_threat_model_sha256": "other"}, []string{"staged threat model"}, nil},
		{"scan config", map[string]any{"recipe": `{"scan_config_sha256":"other"}`}, []string{"scan config"}, nil},
		{"skill version", map[string]any{"skill_version": 2}, []string{"skill version"}, nil},
		{"commit", map[string]any{"commit": "fedcba9876543210fedcba9876543210fedcba98"}, []string{"commit"}, nil},
		{"refusal audit warning", map[string]any{"refusal_audit_warning": true}, []string{"refusal audit warning"}, nil},
		{"no threat model staged on either side", map[string]any{"staged_threat_model_sha256": ""}, nil, []string{"staged threat model"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newComparePair(t)
			p.set(t, p.candidate.ID, tc.candidate)
			if tc.unavailable != nil {
				p.set(t, p.baseline.ID, tc.candidate)
			}

			c := p.compare(t)

			if !slices.Equal(c.Mismatches, tc.mismatches) || !slices.Equal(c.Unavailable, tc.unavailable) ||
				c.Comparable() != (tc.mismatches == nil) {
				t.Errorf("mismatches %v unavailable %v, want %v and %v", c.Mismatches, c.Unavailable, tc.mismatches, tc.unavailable)
			}
		})
	}
}

// TestCanonicalVerdicts_latestReviewOverridesVerification pins that a
// confirmed verification counts only until a review exists, and that a
// not_security status overrides both.
func TestCanonicalVerdicts_latestReviewOverridesVerification(t *testing.T) {
	p := newComparePair(t)
	verified := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "verified"}
	reviewed := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "verified then reviewed"}
	notSecurity := db.Finding{ScanID: p.baseline.ID, RepositoryID: p.repo.ID, Title: "not a vulnerability", Status: db.FindingNotSecurity}
	p.create(t, &verified, &reviewed, &notSecurity)
	p.create(t,
		&db.FindingVerification{FindingID: verified.ID, ScanID: p.baseline.ID, Status: "confirmed", Report: "{}"},
		&db.FindingVerification{FindingID: reviewed.ID, ScanID: p.baseline.ID, Status: "confirmed", Report: "{}"},
		&db.FindingReview{FindingID: reviewed.ID, Verdict: "true_positive"},
		&db.FindingReview{FindingID: reviewed.ID, Verdict: "uncertain"},
		&db.FindingVerification{FindingID: notSecurity.ID, ScanID: p.baseline.ID, Status: "confirmed", Report: "{}"},
		&db.FindingReview{FindingID: notSecurity.ID, Verdict: "true_positive"},
	)

	got, err := canonicalVerdicts(p.s.DB, []uint{verified.ID, reviewed.ID, notSecurity.ID})
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint]string{verified.ID: verdictConfirmed, reviewed.ID: "uncertain", notSecurity.ID: string(db.FindingNotSecurity)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("verdicts = %v, want %v", got, want)
	}
}

func TestExperimentTotals_groupsByConfigFingerprint(t *testing.T) {
	p := newComparePair(t)
	for i := range experimentConfigsWindow {
		next := p.baseline
		next.ID = 0
		if err := p.s.DB.Create(&next).Error; err != nil {
			t.Fatal(err)
		}
		p.set(t, next.ID, completeRun(compareBaselineReport))
		p.baseline = next
		edited := p.createCandidate(t, p.s, db.ScanDone, fmt.Sprintf("edited-config-%d", i), nil)
		p.set(t, edited.ID, completeRun(compareCandidateReport))
	}

	totals, err := experimentTotals(p.s.DB, p.exp.Name)
	if err != nil {
		t.Fatal(err)
	}
	if len(totals) != experimentConfigsWindow || totals[0].ConfigSHA256 != "edited-config-4" || totals[4].ConfigSHA256 != "edited-config-0" ||
		totals[0].Runs != 1 {
		t.Errorf("totals = %+v, want the 5 newest configs with one run each, newest first and the original left out", totals)
	}
}
