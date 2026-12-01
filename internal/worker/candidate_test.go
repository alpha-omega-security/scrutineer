package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"gorm.io/gorm"

	"scrutineer/internal/db"
	"scrutineer/internal/db/dbtest"
	"scrutineer/internal/queue"
)

// newCandidateDispatchWorker returns a worker configured with one experiment,
// a done production baseline and a queued candidate of it.
func newCandidateDispatchWorker(t *testing.T) (*Worker, db.Scan, db.Scan) {
	t.Helper()
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/x", Name: "x"}
	gdb.Create(&repo)
	skill := db.Skill{Name: "audit", Description: "x", Body: "b", Active: true, Source: "ui", Version: 1}
	gdb.Create(&skill)
	exp := CandidateExperiment{Name: "trial", Skill: skill.Name, SampleOneIn: 1, Model: "model-b"}
	exp.ConfigSHA256 = CandidateConfigSHA256(exp)
	baseline := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanDone, SkillID: &skill.ID, SkillName: skill.Name}
	gdb.Create(&baseline)
	candidate := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued, SkillID: &skill.ID,
		SkillName: skill.Name, APIToken: testAPIToken, CandidateExperiment: exp.Name,
		CandidateOfScanID: &baseline.ID, CandidateConfigSHA256: exp.ConfigSHA256}
	gdb.Create(&candidate)
	return &Worker{
		DB:                   gdb,
		Log:                  slog.New(slog.NewTextHandler(io.Discard, nil)),
		DataDir:              t.TempDir(),
		Runner:               mustNotRunRunner{t: t},
		PrepareRepoSrc:       stubPrepareRepoSrc,
		CandidateExperiments: map[string]CandidateExperiment{exp.Name: exp},
	}, baseline, candidate
}

func dispatch(t *testing.T, w *Worker, scanID uint) db.Scan {
	t.Helper()
	body, _ := json.Marshal(queue.Payload{ScanID: scanID})
	if err := w.wrap(w.doSkill)(context.Background(), body); err != nil {
		t.Fatalf("wrap: %v", err)
	}
	var got db.Scan
	if err := w.DB.First(&got, scanID).Error; err != nil {
		t.Fatal(err)
	}
	return got
}

func TestWrap_cancelsCandidateWhoseExperimentMoved(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Worker)
	}{
		{"experiment removed", func(w *Worker) { w.CandidateExperiments = nil }},
		{"config changed", func(w *Worker) {
			exp := w.CandidateExperiments["trial"]
			exp.Effort = "max"
			exp.ConfigSHA256 = CandidateConfigSHA256(exp)
			w.CandidateExperiments["trial"] = exp
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, _, candidate := newCandidateDispatchWorker(t)
			tc.mutate(w)

			got := dispatch(t, w, candidate.ID)
			if got.Status != db.ScanCancelled || got.Error != CandidateConfigCancelReason {
				t.Fatalf("status %q error %q, want cancelled with %q", got.Status, got.Error, CandidateConfigCancelReason)
			}
			if got.FinishedAt == nil || got.StartedAt != nil || got.APIToken != "" {
				t.Errorf("finished %v started %v token %q, want a terminal row that never started and holds no token",
					got.FinishedAt, got.StartedAt, got.APIToken)
			}
		})
	}
}

// A failed cancel write returns an error, so goqite redelivers the job and the
// row is not left queued with nothing behind it.
func TestWrap_redeliversCandidateWhenTheCancelWriteFails(t *testing.T) {
	w, _, candidate := newCandidateDispatchWorker(t)
	w.CandidateExperiments = nil
	if err := w.DB.Callback().Update().Before("gorm:update").Register("test:fail_cancel", func(tx *gorm.DB) {
		_ = tx.AddError(errors.New("cancel write failed"))
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.DB.Callback().Update().Remove("test:fail_cancel") })

	body, _ := json.Marshal(queue.Payload{ScanID: candidate.ID})
	if err := w.wrap(w.doSkill)(context.Background(), body); err == nil {
		t.Fatal("wrap returned nil, want the write error so the job is redelivered")
	}
	var got db.Scan
	if err := w.DB.First(&got, candidate.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != db.ScanQueued {
		t.Fatalf("status %q, want the row still queued for the redelivery", got.Status)
	}
}

func TestAdmitScan_candidateGateLeavesAPausedRowAlone(t *testing.T) {
	w, _, candidate := newCandidateDispatchWorker(t)
	w.CandidateExperiments = nil
	stale := candidate
	if err := w.DB.Model(&db.Scan{}).Where("id = ?", candidate.ID).
		Updates(map[string]any{"status": db.ScanPaused, "error": "paused by user"}).Error; err != nil {
		t.Fatal(err)
	}

	if _, proceed, err := w.admitScan(context.Background(), &stale, 0); proceed || err != nil {
		t.Fatalf("proceed %v err %v, want the gate to refuse", proceed, err)
	}
	var got db.Scan
	w.DB.First(&got, candidate.ID)
	if got.Status != db.ScanPaused || got.Error != "paused by user" {
		t.Fatalf("status %q error %q, want the paused row untouched", got.Status, got.Error)
	}
}

func TestWrap_cancelsCandidateRequeuedByAccountResume(t *testing.T) {
	w, _, candidate := newCandidateDispatchWorker(t)
	sqldb, err := w.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	q, err := queue.New(sqldb, w.Log, 1, queue.SQLite)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	w.Queue, w.Now = q, func() time.Time { return now }
	if err := w.DB.Model(&db.Scan{}).Where("id = ?", candidate.ID).Updates(map[string]any{
		"status": db.ScanPaused, "error": accountPauseReason(&past), "paused_until": &past,
	}).Error; err != nil {
		t.Fatal(err)
	}
	w.CandidateExperiments = nil

	if resumed, err := w.resumeAccountPaused(context.Background()); err != nil || resumed != 1 {
		t.Fatalf("resumed %d err %v, want the candidate re-queued", resumed, err)
	}
	got := dispatch(t, w, candidate.ID)
	if got.Status != db.ScanCancelled || got.Error != CandidateConfigCancelReason {
		t.Fatalf("status %q error %q, want cancelled with %q", got.Status, got.Error, CandidateConfigCancelReason)
	}
}

func TestAdmitScan_candidateGateAdmitsMatchingAndProduction(t *testing.T) {
	w, baseline, candidate := newCandidateDispatchWorker(t)
	production := db.Scan{RepositoryID: baseline.RepositoryID, Kind: JobSkill, Status: db.ScanQueued,
		SkillID: baseline.SkillID, SkillName: baseline.SkillName}
	w.DB.Create(&production)

	for _, scan := range []db.Scan{candidate, production} {
		release, proceed, err := w.admitScan(context.Background(), &scan, 0)
		if !proceed || err != nil {
			t.Fatalf("scan %d: proceed %v err %v, want admitted", scan.ID, proceed, err)
		}
		release(true)
		var got db.Scan
		w.DB.First(&got, scan.ID)
		if got.Status != db.ScanQueued {
			t.Errorf("scan %d: status %q, want still queued", scan.ID, got.Status)
		}
	}
}
