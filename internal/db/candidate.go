package db

import (
	"errors"

	"gorm.io/gorm"
)

// ErrCandidateProductionWrite is returned by every production write path
// handed a candidate scan.
var ErrCandidateProductionWrite = errors.New("candidate scan may not write production state")

func (s Scan) IsCandidate() bool { return s.CandidateOfScanID != nil }

func ProductionScans(tx *gorm.DB) *gorm.DB { return tx.Where("candidate_of_scan_id IS NULL") }
