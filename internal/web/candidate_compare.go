package web

import (
	"encoding/json"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

// Measure is one side of a compared metric. OK false means the value is
// unavailable for the reason in Why, never zero.
type Measure struct {
	Value float64
	OK    bool
	Why   string
}

func unavailable(why string) Measure { return Measure{Why: why} }

func (m Measure) Format(format string) string {
	if !m.OK {
		return "unavailable: " + m.Why
	}
	return fmt.Sprintf(format, m.Value)
}

func (m *Measure) add(v float64) {
	if m.OK {
		m.Value += v
	}
}

const (
	verdictConfirmed     = "confirmed"
	verdictFalsePositive = "false_positive"
	verdictUnassessed    = "unassessed"
)

// pairRow is one fingerprint of a comparison. Baseline and Candidate are
// parsed from the scans' reports, never canonical rows, so a streamed preview
// the baseline retracted is not in it.
type pairRow struct {
	Fingerprint         string
	Baseline, Candidate *db.Finding
	SeverityDiffers     bool
	CanonicalID         *uint
	Verdict             string
	Assessment          *db.CandidateAssessment
}

// candidateComparison pairs a candidate's experiment attempts with the
// production scan it trials. Index 0 of every two-sided measure is the
// baseline and index 1 the candidate.
type candidateComparison struct {
	Candidate db.Scan
	Baseline  *db.Scan // nil when the baseline was deleted
	Measured  *db.Scan // latest complete attempt, nil when none finished cleanly
	Attempts  []db.Scan
	// FindingsWhy says why the finding buckets are unavailable, "" when both
	// reports were parsed.
	FindingsWhy                       string
	Mismatches                        []string
	Unavailable                       []string
	Both, BaselineOnly, CandidateOnly []pairRow
	Cost, Tokens, Turns, Seconds      [2]Measure
	FailedAttempts                    int
	// Effort counts analyst actions on the canonical findings for the baseline
	// and the assessments used for the candidate. Time spent is not recorded.
	Effort [2]Measure
}

func (c candidateComparison) Comparable() bool {
	return c.FindingsWhy == "" && len(c.Mismatches) == 0
}

const comparisonScanColumns = `id, repository_id, skill_id, skill_name, sub_path, model, status, "commit", recipe,
	cost_usd, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, turns, started_at, finished_at,
	cost_capped, max_turns_hit, refusal_audit_warning, staged_threat_model_sha256, skill_version, skills_repo_sha`

// buildCandidateComparison needs the candidate's repository_id, skill_id and
// three candidate columns.
func buildCandidateComparison(gdb *gorm.DB, candidate db.Scan) (candidateComparison, error) {
	c := candidateComparison{Candidate: candidate}
	if err := gdb.Select(comparisonScanColumns).
		Where("candidate_of_scan_id = ? AND candidate_experiment = ? AND candidate_config_sha256 = ?",
			candidate.CandidateOfScanID, candidate.CandidateExperiment, candidate.CandidateConfigSHA256).
		Order("id").Find(&c.Attempts).Error; err != nil {
		return c, err
	}
	var baseline db.Scan
	switch err := gdb.Select(comparisonScanColumns+", report").Where("id = ?", candidate.CandidateOfScanID).First(&baseline).Error; {
	case err == nil:
		c.Baseline = &baseline
	case !errors.Is(err, gorm.ErrRecordNotFound):
		return c, err
	}
	for i, a := range c.Attempts {
		switch {
		case a.Status == db.ScanFailed || a.Status == db.ScanCancelled || a.Status == db.ScanSkipped:
			c.FailedAttempts++
		case a.Status == db.ScanDone && !a.CostCapped && !a.MaxTurnsHit:
			c.Measured = &c.Attempts[i]
		}
	}
	c.Cost[1], c.Tokens[1], c.Turns[1], c.Seconds[1] = spendMeasures(c.Attempts)

	if c.Baseline == nil {
		u := unavailable("baseline deleted")
		c.Cost[0], c.Tokens[0], c.Turns[0], c.Seconds[0] = u, u, u, u
	} else {
		c.Cost[0], c.Tokens[0], c.Turns[0], c.Seconds[0] = spendMeasures([]db.Scan{baseline})
	}
	switch {
	case c.Baseline == nil:
		c.FindingsWhy = "baseline deleted"
	case c.Measured == nil:
		c.FindingsWhy = "no complete attempt"
	default:
		c.Mismatches, c.Unavailable = comparability(baseline, *c.Measured)
		if err := c.bucketFindings(gdb); err != nil {
			return c, err
		}
	}
	if c.FindingsWhy != "" {
		c.Effort = [2]Measure{unavailable(c.FindingsWhy), unavailable(c.FindingsWhy)}
	}
	return c, nil
}

// spendMeasures sums what every scan cost. A run still in flight makes the
// whole side unavailable, because its totals are not final.
func spendMeasures(scans []db.Scan) (cost, tokens, turns, seconds Measure) {
	cost, tokens, turns, seconds = Measure{OK: true}, Measure{OK: true}, Measure{OK: true}, Measure{OK: true}
	for _, s := range scans {
		if !s.Status.Terminal() {
			u := unavailable("attempt not finished")
			return u, u, u, u
		}
		if s.CostUnpriced() {
			cost = unavailable("unpriced run")
		}
		// An attempt cancelled while queued has no start time and spent nothing.
		if (s.StartedAt == nil || s.FinishedAt == nil) && s.TotalInputTokens()+s.OutputTokens > 0 {
			seconds = unavailable("missing timestamp")
		}
		cost.add(s.CostUSD)
		tokens.add(float64(s.TotalInputTokens() + s.OutputTokens))
		turns.add(float64(s.Turns))
		seconds.add(s.Duration().Seconds())
	}
	return cost, tokens, turns, seconds
}

func comparability(baseline, attempt db.Scan) (mismatches, unavailableInputs []string) {
	if baseline.Commit != attempt.Commit {
		mismatches = append(mismatches, "commit")
	}
	switch {
	case baseline.StagedThreatModelSHA256 == "" && attempt.StagedThreatModelSHA256 == "":
		unavailableInputs = append(unavailableInputs, "staged threat model")
	case baseline.StagedThreatModelSHA256 != attempt.StagedThreatModelSHA256:
		mismatches = append(mismatches, "staged threat model")
	}
	if recipeScanConfig(baseline) != recipeScanConfig(attempt) {
		mismatches = append(mismatches, "scan config")
	}
	if baseline.SkillVersion != attempt.SkillVersion {
		mismatches = append(mismatches, "skill version")
	}
	if baseline.SkillsRepoSHA != attempt.SkillsRepoSHA {
		mismatches = append(mismatches, "skills repository commit")
	}
	if baseline.RefusalAuditWarning || attempt.RefusalAuditWarning {
		mismatches = append(mismatches, "refusal audit warning")
	}
	return mismatches, unavailableInputs
}

func recipeScanConfig(s db.Scan) string {
	var r worker.ScanRecipe
	_ = json.Unmarshal([]byte(s.Recipe), &r)
	return r.ScanConfigSHA256
}

func (c *candidateComparison) bucketFindings(gdb *gorm.DB) error {
	var skill db.Skill
	switch err := gdb.Select("id, schema_json, min_confidence").Where("id = ?", c.Candidate.SkillID).First(&skill).Error; {
	case errors.Is(err, gorm.ErrRecordNotFound):
		c.FindingsWhy = "skill deleted"
		return nil
	case err != nil:
		return err
	}
	base, err := worker.ReportFindings(&skill, c.Baseline, c.Baseline.Report)
	if err != nil {
		c.FindingsWhy = "baseline report does not parse with the current skill schema"
		return nil
	}
	if err := gdb.Model(&db.Scan{}).Select("report").Where("id = ?", c.Measured.ID).Scan(&c.Measured.Report).Error; err != nil {
		return err
	}
	cand, err := worker.ReportFindings(&skill, c.Measured, c.Measured.Report)
	if err != nil {
		c.FindingsWhy = "candidate report does not parse with the current skill schema"
		return nil
	}

	byFingerprint := map[string]*pairRow{}
	var rows []*pairRow
	row := func(fp string) *pairRow {
		if r, ok := byFingerprint[fp]; ok {
			return r
		}
		r := &pairRow{Fingerprint: fp, Verdict: verdictUnassessed}
		byFingerprint[fp] = r
		rows = append(rows, r)
		return r
	}
	for i := range base {
		row(base[i].Fingerprint).Baseline = &base[i]
	}
	for i := range cand {
		row(cand[i].Fingerprint).Candidate = &cand[i]
	}
	if err := c.judge(gdb, rows); err != nil {
		return err
	}
	for _, r := range rows {
		switch {
		case r.Candidate == nil:
			c.BaselineOnly = append(c.BaselineOnly, *r)
		case r.Baseline == nil:
			c.CandidateOnly = append(c.CandidateOnly, *r)
		default:
			r.SeverityDiffers = r.Baseline.Severity != r.Candidate.Severity
			c.Both = append(c.Both, *r)
		}
	}
	return nil
}

// judge takes a matched fingerprint's verdict from its canonical finding and
// an unmatched one's from candidate_assessments.
func (c *candidateComparison) judge(gdb *gorm.DB, rows []*pairRow) error {
	c.Effort = [2]Measure{{OK: true}, {OK: true}}
	fingerprints := make([]string, len(rows))
	for i, r := range rows {
		fingerprints[i] = r.Fingerprint
	}
	var canonical []db.Finding
	if err := gdb.Select("id, fingerprint").Where("repository_id = ? AND fingerprint IN ?", c.Candidate.RepositoryID, fingerprints).
		Order("id").Find(&canonical).Error; err != nil {
		return err
	}
	canonicalIDs := map[string]uint{}
	var ids []uint
	for _, f := range canonical {
		if _, ok := canonicalIDs[f.Fingerprint]; !ok {
			canonicalIDs[f.Fingerprint] = f.ID
			ids = append(ids, f.ID)
		}
	}
	verdicts, err := canonicalVerdicts(gdb, ids)
	if err != nil {
		return err
	}
	var assessments []db.CandidateAssessment
	if err := gdb.Select("fingerprint", "verdict", "note", "by").Where("repository_id = ? AND fingerprint IN ?", c.Candidate.RepositoryID, fingerprints).
		Find(&assessments).Error; err != nil {
		return err
	}
	assessed := map[string]*db.CandidateAssessment{}
	for i, a := range assessments {
		assessed[a.Fingerprint] = &assessments[i]
	}
	var baselineIDs []uint
	for _, r := range rows {
		if id, ok := canonicalIDs[r.Fingerprint]; ok {
			r.CanonicalID = &id
			if r.Baseline != nil {
				baselineIDs = append(baselineIDs, id)
			}
			if v, ok := verdicts[id]; ok {
				r.Verdict = v
			}
			continue
		}
		a, ok := assessed[r.Fingerprint]
		if !ok {
			continue
		}
		c.Effort[1].Value++
		r.Assessment = a
		r.Verdict = a.Verdict
		if a.Verdict == "true_positive" {
			r.Verdict = verdictConfirmed
		}
	}
	for _, q := range []*gorm.DB{
		gdb.Model(&db.FindingNote{}).Where("finding_id IN ?", baselineIDs),
		gdb.Model(&db.FindingReview{}).Where("finding_id IN ?", baselineIDs),
		gdb.Model(&db.FindingHistory{}).Where("finding_id IN ? AND source = ?", baselineIDs, db.SourceAnalyst),
	} {
		var n int64
		if err := q.Count(&n).Error; err != nil {
			return err
		}
		c.Effort[0].Value += float64(n)
	}
	return nil
}

// canonicalVerdicts takes a finding's verdict from its latest review, read as
// confirmed for a true positive. A finding with no review is confirmed when a
// verification confirmed it, and a not_security finding reads as such.
func canonicalVerdicts(gdb *gorm.DB, ids []uint) (map[uint]string, error) {
	var confirmed []uint
	if err := gdb.Model(&db.FindingVerification{}).Where("finding_id IN ? AND status = ?", ids, "confirmed").
		Pluck("finding_id", &confirmed).Error; err != nil {
		return nil, err
	}
	verdicts := map[uint]string{}
	for _, id := range confirmed {
		verdicts[id] = verdictConfirmed
	}
	var reviews []db.FindingReview
	if err := gdb.Select("finding_id, verdict").Where("finding_id IN ?", ids).Order("id").Find(&reviews).Error; err != nil {
		return nil, err
	}
	for _, r := range reviews {
		verdicts[r.FindingID] = r.Verdict
		if r.Verdict == "true_positive" {
			verdicts[r.FindingID] = verdictConfirmed
		}
	}
	var notSecurity []uint
	if err := gdb.Model(&db.Finding{}).Where("id IN ? AND status = ?", ids, db.FindingNotSecurity).
		Pluck("id", &notSecurity).Error; err != nil {
		return nil, err
	}
	for _, id := range notSecurity {
		verdicts[id] = string(db.FindingNotSecurity)
	}
	return verdicts, nil
}

// experimentTotal aggregates one experiment configuration. Findings and spend
// count only comparable pairs, and spend only those where both sides have
// cost, tokens and duration.
type experimentTotal struct {
	ConfigSHA256                         string
	Runs, Comparable, FailedAttempts     int
	AdditionalConfirmed, MissedConfirmed int
	Unassessed                           int
	FalsePositives                       [2]int
	Priced                               int
	Cost, Tokens, Seconds                [2]float64
	Latest                               []candidateComparison
}

const (
	experimentConfigsWindow = 5
	experimentTotalsWindow  = 50
	experimentLatestPairs   = 10
)

// experimentTotals groups an experiment's latest root candidates by config
// fingerprint, newest configuration first, so an edited experiment starts a
// new group.
func experimentTotals(gdb *gorm.DB, name string) ([]experimentTotal, error) {
	var configs []string
	if err := gdb.Model(&db.Scan{}).Where("candidate_experiment = ? AND parent_scan_id IS NULL", name).
		Group("candidate_config_sha256").Order("MAX(id) DESC").Limit(experimentConfigsWindow).
		Pluck("candidate_config_sha256", &configs).Error; err != nil {
		return nil, err
	}
	totals := make([]experimentTotal, 0, len(configs))
	for _, config := range configs {
		var candidates []db.Scan
		if err := gdb.Select("id, repository_id, skill_id, candidate_experiment, candidate_of_scan_id, candidate_config_sha256").
			Where("candidate_experiment = ? AND candidate_config_sha256 = ? AND parent_scan_id IS NULL", name, config).
			Order("id DESC").Limit(experimentTotalsWindow).Find(&candidates).Error; err != nil {
			return nil, err
		}
		t := experimentTotal{ConfigSHA256: config, Runs: len(candidates)}
		for _, candidate := range candidates {
			c, err := buildCandidateComparison(gdb, candidate)
			if err != nil {
				return nil, err
			}
			t.add(c)
			if len(t.Latest) < experimentLatestPairs {
				t.Latest = append(t.Latest, c)
			}
		}
		totals = append(totals, t)
	}
	return totals, nil
}

func (t *experimentTotal) add(c candidateComparison) {
	t.FailedAttempts += c.FailedAttempts
	if !c.Comparable() {
		return
	}
	t.Comparable++
	for _, r := range c.CandidateOnly {
		switch r.Verdict {
		case verdictConfirmed:
			t.AdditionalConfirmed++
		case verdictFalsePositive:
			t.FalsePositives[1]++
		case verdictUnassessed:
			t.Unassessed++
		}
	}
	for _, r := range c.BaselineOnly {
		if r.Verdict == verdictConfirmed {
			t.MissedConfirmed++
		}
		if r.Verdict == verdictFalsePositive {
			t.FalsePositives[0]++
		}
	}
	for _, r := range c.Both {
		if r.Verdict == verdictFalsePositive {
			t.FalsePositives[0]++
			t.FalsePositives[1]++
		}
	}
	for side := range 2 {
		if !c.Cost[side].OK || !c.Tokens[side].OK || !c.Seconds[side].OK {
			return
		}
	}
	t.Priced++
	for side := range 2 {
		t.Cost[side] += c.Cost[side].Value
		t.Tokens[side] += c.Tokens[side].Value
		t.Seconds[side] += c.Seconds[side].Value
	}
}
