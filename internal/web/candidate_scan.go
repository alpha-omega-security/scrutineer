package web

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

// ErrCandidateRefused is returned by enqueueSkillWith for a candidate whose
// experiment is gone or changed since the marker was recorded, or whose opts
// carry something a candidate may not. scanRetry maps it to a 422.
var ErrCandidateRefused = errors.New("candidate scan refused")

var fullCommitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// parentCandidateLink returns the candidate marker of the scan a retry reruns,
// nil when that scan is a production one.
func (s *Server) parentCandidateLink(parentID uint) (*CandidateLink, error) {
	var parent db.Scan
	if err := s.DB.Select("id, candidate_experiment, candidate_of_scan_id, candidate_config_sha256").
		First(&parent, parentID).Error; err != nil {
		return nil, fmt.Errorf("load parent scan %d: %w", parentID, err)
	}
	if !parent.IsCandidate() {
		return nil, nil
	}
	return &CandidateLink{
		Experiment:   parent.CandidateExperiment,
		OfScanID:     *parent.CandidateOfScanID,
		ConfigSHA256: parent.CandidateConfigSHA256,
	}, nil
}

// resolveCandidateEnqueue takes a retry's candidate marker from its parent row,
// whatever the caller's opts say, then refuses a candidate whose experiment no
// longer matches the live config. A model outside the pick list is refused
// rather than left to the skill-model fallback, which would run something the
// experiment never named.
func (s *Server) resolveCandidateEnqueue(opts *ScanOpts, sk db.Skill) error {
	if opts.ParentScanID != nil {
		candidate, err := s.parentCandidateLink(*opts.ParentScanID)
		if err != nil {
			return err
		}
		opts.Candidate = candidate
	}
	c := opts.Candidate
	if c == nil {
		return nil
	}
	exp, ok := s.Worker.CandidateExperiments[c.Experiment]
	switch {
	case !ok:
		return fmt.Errorf("%w: experiment %q is not configured", ErrCandidateRefused, c.Experiment)
	case exp.ConfigSHA256 != c.ConfigSHA256:
		return fmt.Errorf("%w: experiment %q changed since the candidate was enqueued", ErrCandidateRefused, c.Experiment)
	case exp.Skill != sk.Name:
		return fmt.Errorf("%w: experiment %q trials skill %q, not %q", ErrCandidateRefused, c.Experiment, exp.Skill, sk.Name)
	case !ValidModel(opts.Model):
		return fmt.Errorf("%w: model %q is not in the model list", ErrCandidateRefused, opts.Model)
	case opts.ScanGroup != "" || opts.TriageScanID != nil || opts.FindingID != nil || opts.BaselineScanID != nil:
		return fmt.Errorf("%w: a candidate cannot join a scan group, a triage, a finding or a fix validation", ErrCandidateRefused)
	}
	return nil
}

// selectCandidate hashes the experiment and baseline identity, so a
// completion-hook redelivery rolls the same result.
func selectCandidate(name string, baselineID uint, oneIn int) bool {
	sum := sha256.Sum256(fmt.Appendf(nil, "candidate-experiment:%s:%d", name, baselineID))
	return binary.BigEndian.Uint64(sum[:])%uint64(oneIn) == 0
}

// candidateBaseline reports whether a finalized scan can be trialled. Diff
// baselines are out because diffBaseline rejects a ref mismatch, and local
// repositories because their checkout ignores Ref.
func candidateBaseline(scan *db.Scan) bool {
	return !scan.IsCandidate() && scan.Status == db.ScanDone && !scan.CostCapped && !scan.MaxTurnsHit &&
		scan.Kind == worker.JobSkill && scan.SkillID != nil &&
		scan.BaselineScanID == nil && scan.FindingID == nil && scan.DependentID == nil &&
		scan.ExplorationMode == "" && len(scan.ImportPayload) == 0 &&
		scan.RescanMode != db.ScanRescanModeDiff && fullCommitSHA.MatchString(scan.Commit) &&
		!scan.Repository.IsLocal()
}

func (s *Server) autoEnqueueCandidateScans(baseline *db.Scan) {
	experiments := s.Worker.CandidateExperiments
	if len(experiments) == 0 || !candidateBaseline(baseline) {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(experiments)) {
		exp := experiments[name]
		if exp.Skill != baseline.SkillName || !selectCandidate(name, baseline.ID, exp.SampleOneIn) {
			continue
		}
		model := cmp.Or(exp.Model, baseline.Model)
		if exp.Prompt == "" && model == baseline.Model && cmp.Or(exp.Effort, s.DefaultEffort()) == baseline.Effort {
			continue
		}
		if err := s.enqueueCandidateScan(baseline, name, exp, model); err != nil {
			s.Log.Warn("candidate scan: enqueue", "scan", baseline.ID, "experiment", name, "err", err)
		}
	}
}

func (s *Server) enqueueCandidateScan(baseline *db.Scan, name string, exp worker.CandidateExperiment, model string) error {
	s.agentEnqueueMu.Lock()
	defer s.agentEnqueueMu.Unlock()
	var existing int64
	if err := s.DB.Model(&db.Scan{}).Where("candidate_of_scan_id = ? AND candidate_experiment = ?", baseline.ID, name).
		Count(&existing).Error; err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}
	_, err := s.enqueueSkillWith(context.Background(), baseline.RepositoryID, *baseline.SkillID, ScanOpts{
		Ref:          baseline.Commit,
		SubPath:      baseline.SubPath,
		ScopeMode:    baseline.ScopeMode,
		FocusArea:    baseline.FocusArea,
		Profile:      baseline.Profile,
		EgressPolicy: baseline.EgressPolicy,
		Model:        model,
		Effort:       exp.Effort,
		MaxCostUSD:   exp.MaxCostUSD,
		RescanMode:   db.ScanRescanModeFull,
		Candidate:    &CandidateLink{Experiment: name, OfScanID: baseline.ID, ConfigSHA256: exp.ConfigSHA256},
	})
	return err
}
