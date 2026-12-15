package db

import (
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// CandidateAssessment is an operator verdict on a fingerprint a candidate scan
// reported with no canonical finding behind it. Keyed by repository and
// fingerprint so a later candidate or retry reuses it. It never becomes a
// FindingReview, because a false_positive review feeds skill feedback.
type CandidateAssessment struct {
	ID           uint   `gorm:"primarykey"`
	RepositoryID uint   `gorm:"not null;uniqueIndex:idx_candidate_assessment,priority:1"`
	Fingerprint  string `gorm:"not null;uniqueIndex:idx_candidate_assessment,priority:2"`
	Verdict      string `gorm:"not null"` // true_positive | false_positive | uncertain
	Note         string `gorm:"type:text"`
	By           string
	// ScanID is the candidate scan the verdict was made from, informational.
	ScanID uint `gorm:"index"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// SetCandidateAssessment records a's verdict, replacing an earlier one on the
// same repository and fingerprint.
func SetCandidateAssessment(gdb *gorm.DB, a *CandidateAssessment) error {
	return gdb.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "repository_id"}, {Name: "fingerprint"}},
		DoUpdates: clause.AssignmentColumns([]string{"verdict", "note", "by", "scan_id", "updated_at"}),
	}).Create(a).Error
}
