package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

const (
	candidateTestCommit    = "0123456789abcdef0123456789abcdef01234567"
	candidateTestSkill     = "candidate-audit"
	candidateTestFocusArea = `{"name":"parser","paths":["parser/**"],"surface":"request bytes"}`
	candidateTestEgress    = "locked-down"
	candidateTestName      = "trial"
)

type candidateFixture struct {
	repo     db.Repository
	skill    db.Skill
	baseline db.Scan
	exp      worker.CandidateExperiment
}

func newCandidateFixture(t *testing.T, s *Server) *candidateFixture {
	t.Helper()
	if len(Models) < 2 {
		t.Fatalf("need two models in the pick list, have %d", len(Models))
	}
	repo := db.Repository{URL: "https://example.com/candidate", Name: "candidate"}
	if err := s.DB.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	skill := db.Skill{Name: candidateTestSkill, Description: "d", Body: "b", OutputFile: "report.json",
		OutputKind: "findings", Version: 1, Active: true, Source: "ui"}
	if err := s.DB.Create(&skill).Error; err != nil {
		t.Fatal(err)
	}
	baseline := db.Scan{RepositoryID: repo.ID, Kind: worker.JobSkill, Status: db.ScanDone,
		StatusPriority: db.StatusPriorityFor(db.ScanDone), SkillID: &skill.ID, SkillName: skill.Name,
		Commit: candidateTestCommit, Model: Models[0].ID, Effort: "high", SubPath: "pkg/parser", ScopeMode: "soft",
		FocusArea: candidateTestFocusArea, Profile: "go", EgressPolicy: candidateTestEgress,
		RescanMode: db.ScanRescanModeFull}
	if err := s.DB.Create(&baseline).Error; err != nil {
		t.Fatal(err)
	}
	baseline.Repository = repo
	exp := worker.CandidateExperiment{Name: candidateTestName, Skill: skill.Name, SampleOneIn: 1,
		Model: Models[1].ID, Effort: "max", MaxCostUSD: 2.5}
	exp.ConfigSHA256 = worker.CandidateConfigSHA256(exp)
	s.ScanEgressPolicies = []string{candidateTestEgress}
	s.Worker.CandidateExperiments = map[string]worker.CandidateExperiment{exp.Name: exp}
	return &candidateFixture{repo: repo, skill: skill, baseline: baseline, exp: exp}
}

func (f *candidateFixture) setExperiment(s *Server, exp worker.CandidateExperiment) {
	f.exp = exp
	s.Worker.CandidateExperiments = map[string]worker.CandidateExperiment{exp.Name: exp}
}

// createCandidate inserts a candidate row of the fixture's baseline directly.
// parent is nil for the root candidate and set for a retry of it.
func (f *candidateFixture) createCandidate(t *testing.T, s *Server, status db.ScanStatus, configSHA256 string, parent *uint) db.Scan {
	t.Helper()
	candidate := db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: status,
		StatusPriority: db.StatusPriorityFor(status), SkillID: &f.skill.ID, SkillName: f.skill.Name,
		Ref: candidateTestCommit, Model: f.exp.Model, Effort: f.exp.Effort, SubPath: f.baseline.SubPath,
		RescanMode: db.ScanRescanModeFull, CandidateExperiment: f.exp.Name, CandidateOfScanID: &f.baseline.ID,
		CandidateConfigSHA256: configSHA256, ParentScanID: parent}
	if err := s.DB.Create(&candidate).Error; err != nil {
		t.Fatal(err)
	}
	return candidate
}

func scansAfter(t *testing.T, s *Server, id uint) []db.Scan {
	t.Helper()
	var scans []db.Scan
	if err := s.DB.Where("id > ?", id).Order("id").Find(&scans).Error; err != nil {
		t.Fatal(err)
	}
	return scans
}

func TestAutoEnqueueCandidateScans_enqueuesPinnedCandidate(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)

	s.onScanFinalized(&f.baseline)

	scans := scansAfter(t, s, f.baseline.ID)
	if len(scans) != 1 {
		t.Fatalf("scans created = %d, want exactly the candidate: %+v", len(scans), scans)
	}
	got := scans[0]
	b := f.baseline
	if got.Ref != b.Commit || got.SubPath != b.SubPath || got.ScopeMode != b.ScopeMode ||
		got.FocusArea != b.FocusArea || got.Profile != b.Profile || got.EgressPolicy != b.EgressPolicy {
		t.Errorf("pinned inputs = ref %q sub_path %q scope %q focus %q profile %q egress %q, want the baseline's",
			got.Ref, got.SubPath, got.ScopeMode, got.FocusArea, got.Profile, got.EgressPolicy)
	}
	if got.Model != f.exp.Model || got.Effort != f.exp.Effort || got.MaxCostUSD != f.exp.MaxCostUSD {
		t.Errorf("model %q effort %q cap %v, want the experiment's", got.Model, got.Effort, got.MaxCostUSD)
	}
	if got.ScanGroup != "" || got.TriageScanID != nil || got.BaselineScanID != nil || got.FindingID != nil || got.SessionID != "" {
		t.Errorf("candidate joined production work: group %q triage %v baseline %v finding %v session %q",
			got.ScanGroup, got.TriageScanID, got.BaselineScanID, got.FindingID, got.SessionID)
	}
	if got.CandidateOfScanID == nil || *got.CandidateOfScanID != b.ID || got.CandidateExperiment != f.exp.Name ||
		got.CandidateConfigSHA256 != f.exp.ConfigSHA256 {
		t.Errorf("marker = of %v experiment %q config %q, want %d %q %q", got.CandidateOfScanID,
			got.CandidateExperiment, got.CandidateConfigSHA256, b.ID, f.exp.Name, f.exp.ConfigSHA256)
	}
	if got.Status != db.ScanQueued || got.RescanMode != db.ScanRescanModeFull {
		t.Errorf("status %q rescan %q, want queued full", got.Status, got.RescanMode)
	}
}

func TestAutoEnqueueCandidateScans_skipsIneligible(t *testing.T) {
	other := uint(1)
	cases := []struct {
		name   string
		mutate func(*Server, *candidateFixture)
	}{
		{"candidate baseline", func(_ *Server, f *candidateFixture) { f.baseline.CandidateOfScanID = &other }},
		{"failed", func(_ *Server, f *candidateFixture) { f.baseline.Status = db.ScanFailed }},
		{"cost capped", func(_ *Server, f *candidateFixture) { f.baseline.CostCapped = true }},
		{"max turns", func(_ *Server, f *candidateFixture) { f.baseline.MaxTurnsHit = true }},
		{"diff rescan", func(_ *Server, f *candidateFixture) { f.baseline.RescanMode = db.ScanRescanModeDiff }},
		{"local repository", func(_ *Server, f *candidateFixture) { f.baseline.Repository.URL = "file:///srv/candidate" }},
		{"short commit", func(_ *Server, f *candidateFixture) { f.baseline.Commit = "0123456" }},
		{"exploration", func(_ *Server, f *candidateFixture) { f.baseline.ExplorationMode = worker.ExplorationRandomDig }},
		{"finding scoped", func(_ *Server, f *candidateFixture) { f.baseline.FindingID = &other }},
		{"import", func(_ *Server, f *candidateFixture) { f.baseline.ImportPayload = []byte(`{"findings":[]}`) }},
		{"skill mismatch", func(s *Server, f *candidateFixture) {
			exp := f.exp
			exp.Skill = "another-skill"
			f.setExperiment(s, exp)
		}},
		{"same model and effort without prompt", func(s *Server, f *candidateFixture) {
			exp := f.exp
			exp.Model, exp.Effort = f.baseline.Model, f.baseline.Effort
			f.setExperiment(s, exp)
		}},
		{"default effort equals the baseline's", func(s *Server, f *candidateFixture) {
			exp := f.exp
			exp.Model, exp.Effort = "", ""
			f.baseline.Effort = s.DefaultEffort()
			f.setExperiment(s, exp)
		}},
		{"sample miss", func(s *Server, f *candidateFixture) {
			exp := f.exp
			for exp.SampleOneIn = 2; selectCandidate(exp.Name, f.baseline.ID, exp.SampleOneIn); exp.SampleOneIn++ {
			}
			f.setExperiment(s, exp)
		}},
		{"no experiments", func(s *Server, _ *candidateFixture) { s.Worker.CandidateExperiments = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			f := newCandidateFixture(t, s)
			tc.mutate(s, f)

			s.autoEnqueueCandidateScans(&f.baseline)

			if scans := scansAfter(t, s, f.baseline.ID); len(scans) != 0 {
				t.Fatalf("enqueued %d scans, want none: %+v", len(scans), scans)
			}
		})
	}
}

func TestAutoEnqueueCandidateScans_promptOnlyExperimentRuns(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	exp := f.exp
	exp.Model, exp.Effort, exp.Prompt = "", "", "Audit the parser only."
	f.baseline.Effort = s.DefaultEffort()
	f.setExperiment(s, exp)

	s.autoEnqueueCandidateScans(&f.baseline)

	scans := scansAfter(t, s, f.baseline.ID)
	if len(scans) != 1 || scans[0].Model != f.baseline.Model || !scans[0].IsCandidate() {
		t.Fatalf("scans = %+v, want one candidate on the baseline's model", scans)
	}
}

func TestAutoEnqueueCandidateScans_hookRedeliveryEnqueuesOnce(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)

	s.onScanFinalized(&f.baseline)
	s.onScanFinalized(&f.baseline)

	if scans := scansAfter(t, s, f.baseline.ID); len(scans) != 1 {
		t.Fatalf("scans = %d, want one candidate: %+v", len(scans), scans)
	}
}

// A root candidate committed on another connection between the pre-check and
// the insert leaves the unique index as the only guard.
func TestAutoEnqueueCandidateScans_uniqueIndexRefusesRacingRoot(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)

	const callback = "test:competing_candidate"
	var competitor db.Scan
	fired := false
	if err := s.DB.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
		scan, ok := tx.Statement.Dest.(*db.Scan)
		if !ok || !scan.IsCandidate() || fired {
			return
		}
		fired = true
		competitor = db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: db.ScanQueued,
			StatusPriority: db.StatusPriorityFor(db.ScanQueued), SkillID: &f.skill.ID, SkillName: f.skill.Name,
			CandidateExperiment: f.exp.Name, CandidateOfScanID: &f.baseline.ID, CandidateConfigSHA256: f.exp.ConfigSHA256}
		if err := s.DB.Create(&competitor).Error; err != nil {
			_ = tx.AddError(fmt.Errorf("competing insert: %w", err))
		}
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.DB.Callback().Create().Remove(callback); err != nil {
			t.Error(err)
		}
	})

	s.onScanFinalized(&f.baseline)

	if !fired {
		t.Fatal("the enqueue never reached the candidate insert")
	}
	scans := scansAfter(t, s, f.baseline.ID)
	if len(scans) != 1 || scans[0].ID != competitor.ID {
		t.Fatalf("scans = %+v, want only the competing candidate %d", scans, competitor.ID)
	}
}

func TestEnqueueSkillWith_refusesCandidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ScanOpts)
	}{
		{"unknown experiment", func(o *ScanOpts) { o.Candidate.Experiment = "removed" }},
		{"changed config", func(o *ScanOpts) { o.Candidate.ConfigSHA256 = "stale" }},
		{"tier model", func(o *ScanOpts) { o.Model = ModelTierHigh }},
		{"scan group", func(o *ScanOpts) { o.ScanGroup = "batch-1" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			f := newCandidateFixture(t, s)
			opts := ScanOpts{Ref: candidateTestCommit, Model: f.exp.Model, Effort: f.exp.Effort,
				Candidate: &CandidateLink{Experiment: f.exp.Name, OfScanID: f.baseline.ID, ConfigSHA256: f.exp.ConfigSHA256}}
			tc.mutate(&opts)

			_, err := s.enqueueSkillWith(t.Context(), f.repo.ID, f.skill.ID, opts)
			if !errors.Is(err, ErrCandidateRefused) {
				t.Fatalf("err = %v, want ErrCandidateRefused", err)
			}
			if scans := scansAfter(t, s, f.baseline.ID); len(scans) != 0 {
				t.Fatalf("refused enqueue created %d scans", len(scans))
			}

			opts.Candidate = nil
			id, err := s.enqueueSkillWith(t.Context(), f.repo.ID, f.skill.ID, opts)
			if err != nil {
				t.Fatalf("production enqueue: %v", err)
			}
			var got db.Scan
			if err := s.DB.First(&got, id).Error; err != nil {
				t.Fatal(err)
			}
			if got.IsCandidate() || got.CandidateExperiment != "" || got.CandidateConfigSHA256 != "" {
				t.Fatalf("production scan carries a candidate marker: %+v", got)
			}
		})
	}
}

func TestEnqueueSkillWith_candidateMarkerFollowsParent(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	failed := f.createCandidate(t, s, db.ScanFailed, f.exp.ConfigSHA256, nil)

	id, err := s.enqueueSkillWith(t.Context(), f.repo.ID, f.skill.ID, ScanOpts{
		Ref: failed.Ref, Model: failed.Model, Effort: failed.Effort, ParentScanID: &failed.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	var retried db.Scan
	if err := s.DB.First(&retried, id).Error; err != nil {
		t.Fatal(err)
	}
	if retried.CandidateOfScanID == nil || *retried.CandidateOfScanID != f.baseline.ID ||
		retried.CandidateExperiment != f.exp.Name || retried.CandidateConfigSHA256 != f.exp.ConfigSHA256 {
		t.Fatalf("retry of a candidate lost its marker: %+v", retried)
	}

	forged := &CandidateLink{Experiment: f.exp.Name, OfScanID: f.baseline.ID, ConfigSHA256: f.exp.ConfigSHA256}
	id, err = s.enqueueSkillWith(t.Context(), f.repo.ID, f.skill.ID, ScanOpts{
		Model: f.baseline.Model, ParentScanID: &f.baseline.ID, Candidate: forged,
	})
	if err != nil {
		t.Fatal(err)
	}
	var production db.Scan
	if err := s.DB.First(&production, id).Error; err != nil {
		t.Fatal(err)
	}
	if production.IsCandidate() {
		t.Fatalf("retry of a production scan took a forged marker: %+v", production)
	}
}

func TestScanRetry_candidate(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	failed := f.createCandidate(t, s, db.ScanFailed, f.exp.ConfigSHA256, nil)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodPost, fmt.Sprintf("/scans/%d/retry", failed.ID)))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", w.Code, w.Body)
	}
	scans := scansAfter(t, s, failed.ID)
	if len(scans) != 1 {
		t.Fatalf("retry created %d scans, want 1", len(scans))
	}
	got := scans[0]
	if got.ParentScanID == nil || *got.ParentScanID != failed.ID || got.Ref != candidateTestCommit ||
		got.CandidateOfScanID == nil || *got.CandidateOfScanID != f.baseline.ID ||
		got.CandidateExperiment != f.exp.Name || got.CandidateConfigSHA256 != f.exp.ConfigSHA256 {
		t.Fatalf("retried candidate = %+v, want the parent's marker, parent id and pinned ref", got)
	}
}

func TestScanRetry_candidateRefusedWhenExperimentMoved(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Server, *candidateFixture)
		want   string
	}{
		{"removed", func(s *Server, _ *candidateFixture) { s.Worker.CandidateExperiments = nil }, "is not configured"},
		{"changed", func(s *Server, f *candidateFixture) {
			exp := f.exp
			exp.MaxCostUSD = 9
			exp.ConfigSHA256 = worker.CandidateConfigSHA256(exp)
			f.setExperiment(s, exp)
		}, "changed since the candidate was enqueued"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			f := newCandidateFixture(t, s)
			failed := f.createCandidate(t, s, db.ScanFailed, f.exp.ConfigSHA256, nil)
			tc.mutate(s, f)

			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, localReq(http.MethodPost, fmt.Sprintf("/scans/%d/retry", failed.ID)))
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), tc.want) {
				t.Fatalf("status = %d body = %q, want 422 naming %q", w.Code, w.Body, tc.want)
			}
			if scans := scansAfter(t, s, failed.ID); len(scans) != 0 {
				t.Fatalf("refused retry created %d scans", len(scans))
			}
		})
	}
}

func TestScansRetryFailed_skipsCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	production := db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: db.ScanFailed,
		StatusPriority: db.StatusPriorityFor(db.ScanFailed), SkillID: &f.skill.ID, SkillName: f.skill.Name,
		Model: f.baseline.Model, Ref: candidateTestCommit, SubPath: f.baseline.SubPath}
	if err := s.DB.Create(&production).Error; err != nil {
		t.Fatal(err)
	}
	// Both candidates share the failed production scan's (repository, skill,
	// sub_path, ref, finding_id) tuple and are newer than it.
	root := f.createCandidate(t, s, db.ScanFailed, f.exp.ConfigSHA256, nil)
	f.createCandidate(t, s, db.ScanDone, f.exp.ConfigSHA256, &root.ID)
	var maxID uint
	s.DB.Model(&db.Scan{}).Select("MAX(id)").Scan(&maxID)

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, localReq(http.MethodPost, "/scans/retry-failed"))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", w.Code, w.Body)
	}

	scans := scansAfter(t, s, maxID)
	if len(scans) != 1 {
		t.Fatalf("bulk retry created %d scans, want only the production retry: %+v", len(scans), scans)
	}
	if scans[0].IsCandidate() || scans[0].ParentScanID == nil || *scans[0].ParentScanID != production.ID {
		t.Fatalf("bulk retry = %+v, want a production retry of scan %d", scans[0], production.ID)
	}
}

func TestRetryFailedConfirmMentionsCandidates(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	if err := s.DB.Create(&db.Scan{RepositoryID: f.repo.ID, Kind: worker.JobSkill, Status: db.ScanFailed,
		StatusPriority: db.StatusPriorityFor(db.ScanFailed), SkillID: &f.skill.ID, SkillName: f.skill.Name}).Error; err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/scans?status=failed", fmt.Sprintf("/repositories/%d", f.repo.ID)} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, localReq(http.MethodGet, path))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status = %d", path, w.Code)
		}
		if !strings.Contains(w.Body.String(), "Candidate scans are excluded and are retried one at a time.") {
			t.Errorf("%s: retry confirmation does not say candidates are excluded", path)
		}
	}
}

func TestEnqueueSkillWith_candidateLeavesRepositoryUpdatedAt(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := newCandidateFixture(t, s)
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := s.DB.Model(&db.Repository{}).Where("id = ?", f.repo.ID).UpdateColumn("updated_at", old).Error; err != nil {
		t.Fatal(err)
	}
	updatedAt := func() time.Time {
		t.Helper()
		var repo db.Repository
		if err := s.DB.Select("id, updated_at").First(&repo, f.repo.ID).Error; err != nil {
			t.Fatal(err)
		}
		return repo.UpdatedAt
	}

	s.onScanFinalized(&f.baseline)
	if scans := scansAfter(t, s, f.baseline.ID); len(scans) != 1 || !scans[0].IsCandidate() {
		t.Fatalf("scans created = %+v, want the candidate", scans)
	}
	if got := updatedAt(); !got.Equal(old) {
		t.Errorf("updated_at = %v after a candidate enqueue, want %v", got, old)
	}

	if _, err := s.enqueueSkillWith(t.Context(), f.repo.ID, f.skill.ID, ScanOpts{}); err != nil {
		t.Fatalf("production enqueue: %v", err)
	}
	if got := updatedAt(); got.Equal(old) {
		t.Errorf("updated_at = %v after a production enqueue, want it bumped", got)
	}
}
