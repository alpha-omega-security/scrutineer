package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"scrutineer/internal/db"
)

// CandidateExperiment is a validated candidate_experiments entry. Model ""
// runs the baseline's snapshotted model, and Prompt "" keeps the Skill row's
// SKILL.md body.
type CandidateExperiment struct {
	Name, Skill   string
	SampleOneIn   int
	Model, Effort string
	MaxCostUSD    float64
	Prompt        string
	PromptSHA256  string
	ConfigSHA256  string
}

// CandidateConfigSHA256 digests everything that changes what a candidate
// executes. The sample rate only decides which baselines get a candidate, so
// it is left out.
func CandidateConfigSHA256(e CandidateExperiment) string {
	b, _ := json.Marshal(struct {
		Skill, Model, Effort string
		MaxCostUSD           float64
		PromptSHA256         string
	}{e.Skill, e.Model, e.Effort, e.MaxCostUSD, e.PromptSHA256})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// applyCandidatePrompt replaces the SKILL.md body with the experiment's prompt
// in memory only, so the row's frontmatter, allowed tools, output kind and
// schema still apply.
func (w *Worker) applyCandidatePrompt(scan *db.Scan, skill *db.Skill) error {
	if !scan.IsCandidate() {
		return nil
	}
	exp, ok := w.CandidateExperiments[scan.CandidateExperiment]
	if !ok {
		return fmt.Errorf("candidate experiment %q is not configured", scan.CandidateExperiment)
	}
	if exp.Prompt != "" {
		skill.Body = exp.Prompt
	}
	return nil
}
