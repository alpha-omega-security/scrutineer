package db

import "time"

// CandidateDecision is an operator's adopt or reject decision on one candidate
// experiment configuration. Rows are append-only, so the latest one per
// configuration is the standing decision.
type CandidateDecision struct {
	ID           uint   `gorm:"primarykey"`
	Experiment   string `gorm:"not null;index"`
	ConfigSHA256 string `gorm:"not null"`
	Decision     string `gorm:"not null"` // adopt | reject
	// Applied says what an adopt changed or left to the operator. Empty on a
	// reject.
	Applied string `gorm:"type:text"`

	CreatedAt time.Time
}
