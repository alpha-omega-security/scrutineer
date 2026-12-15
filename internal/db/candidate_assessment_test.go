package db

import (
	"testing"

	"gorm.io/gorm"

	"scrutineer/internal/testutil"
)

// Pins that a second verdict on the same repository and fingerprint replaces
// the first while another repository keeps its own row, on both dialects.
func TestSetCandidateAssessment(t *testing.T) {
	checkSetCandidateAssessment(t, newTestDB(t))
}

func TestPostgresSetCandidateAssessment(t *testing.T) {
	gdb, err := OpenBackend(Options{Dialect: DialectPostgres, DSN: testutil.PostgresDSN(t)})
	if err != nil {
		t.Fatal(err)
	}
	closePostgres(t, gdb)
	checkSetCandidateAssessment(t, gdb)
}

func checkSetCandidateAssessment(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	for _, a := range []CandidateAssessment{
		{RepositoryID: 1, Fingerprint: "fp", Verdict: "false_positive", By: "first", ScanID: 1},
		{RepositoryID: 1, Fingerprint: "fp", Verdict: "true_positive", By: "second", ScanID: 2},
		{RepositoryID: 2, Fingerprint: "fp", Verdict: "uncertain", ScanID: 3},
	} {
		if err := SetCandidateAssessment(gdb, &a); err != nil {
			t.Fatal(err)
		}
	}
	var rows []CandidateAssessment
	if err := gdb.Order("repository_id").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Verdict != "true_positive" || rows[0].By != "second" || rows[0].ScanID != 2 || rows[1].Verdict != "uncertain" {
		t.Errorf("assessments = %+v, want repository 1's second verdict and repository 2's own", rows)
	}
}
