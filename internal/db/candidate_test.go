package db

import (
	"testing"

	"gorm.io/gorm"

	"scrutineer/internal/testutil"
)

// Pins that a partial Save never clears the candidate marker and that the
// partial unique index admits one root candidate per baseline and experiment.
func TestCandidateScanColumns(t *testing.T) {
	checkCandidateScanColumns(t, newTestDB(t))
}

func TestPostgresCandidateScanColumns(t *testing.T) {
	gdb, err := OpenBackend(Options{Dialect: DialectPostgres, DSN: testutil.PostgresDSN(t)})
	if err != nil {
		t.Fatal(err)
	}
	closePostgres(t, gdb)
	checkCandidateScanColumns(t, gdb)
}

func checkCandidateScanColumns(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	repo := Repository{URL: "https://example.com/candidate", Name: "candidate"}
	if err := gdb.Create(&repo).Error; err != nil {
		t.Fatal(err)
	}
	baseline := Scan{RepositoryID: repo.ID, Kind: "skill", Status: ScanDone}
	if err := gdb.Create(&baseline).Error; err != nil {
		t.Fatal(err)
	}
	candidate := Scan{RepositoryID: repo.ID, Kind: "skill", Status: ScanQueued, CandidateExperiment: "trial", CandidateOfScanID: &baseline.ID, CandidateConfigSHA256: "abc"}
	if err := gdb.Create(&candidate).Error; err != nil {
		t.Fatal(err)
	}

	var partial Scan
	if err := gdb.Select("id", "status", "repository_id").First(&partial, candidate.ID).Error; err != nil {
		t.Fatal(err)
	}
	if partial.IsCandidate() {
		t.Fatal("partial load carried the marker, the Save below would not exercise the create-only tag")
	}
	partial.Status = ScanDone
	if err := gdb.Save(&partial).Error; err != nil {
		t.Fatal(err)
	}
	var got Scan
	if err := gdb.First(&got, candidate.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != ScanDone {
		t.Errorf("status = %q, want the saved done", got.Status)
	}
	if !got.IsCandidate() || *got.CandidateOfScanID != baseline.ID || got.CandidateExperiment != "trial" || got.CandidateConfigSHA256 != "abc" {
		t.Errorf("candidate columns after Save = %v %q %q, want baseline %d, trial, abc", got.CandidateOfScanID, got.CandidateExperiment, got.CandidateConfigSHA256, baseline.ID)
	}

	var production []uint
	if err := ProductionScans(gdb.Model(&Scan{})).Order("id").Pluck("id", &production).Error; err != nil {
		t.Fatal(err)
	}
	if len(production) != 1 || production[0] != baseline.ID {
		t.Errorf("ProductionScans = %v, want only baseline %d", production, baseline.ID)
	}

	duplicate := Scan{RepositoryID: repo.ID, Kind: "skill", Status: ScanQueued, CandidateExperiment: "trial", CandidateOfScanID: &baseline.ID}
	if err := gdb.Create(&duplicate).Error; err == nil {
		t.Error("second root candidate for the same baseline and experiment was accepted")
	}
	retry := Scan{RepositoryID: repo.ID, Kind: "skill", Status: ScanQueued, CandidateExperiment: "trial", CandidateOfScanID: &baseline.ID, ParentScanID: &candidate.ID}
	if err := gdb.Create(&retry).Error; err != nil {
		t.Errorf("retry of the candidate refused: %v", err)
	}
	other := Scan{RepositoryID: repo.ID, Kind: "skill", Status: ScanQueued, CandidateExperiment: "other", CandidateOfScanID: &baseline.ID}
	if err := gdb.Create(&other).Error; err != nil {
		t.Errorf("root candidate of another experiment refused: %v", err)
	}
}
