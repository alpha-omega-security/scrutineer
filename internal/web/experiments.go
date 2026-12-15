package web

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"gorm.io/gorm"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

type experimentSection struct {
	Name      string
	Config    worker.CandidateExperiment
	Removed   bool
	Totals    []experimentTotal
	Adoption  string
	Decisions []db.CandidateDecision
}

// experiments lists every configured experiment plus every name still on a
// scan row or a decision, so an experiment removed from the config keeps its
// history.
func (s *Server) experiments(w http.ResponseWriter, r *http.Request) {
	var names, decided []string
	if err := s.DB.Model(&db.Scan{}).Where("candidate_experiment != ''").
		Distinct("candidate_experiment").Pluck("candidate_experiment", &names).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.DB.Model(&db.CandidateDecision{}).Distinct("experiment").Pluck("experiment", &decided).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	names = append(names, decided...)
	names = append(names, slices.Collect(maps.Keys(s.Worker.CandidateExperiments))...)
	slices.Sort(names)
	var sections []experimentSection
	for _, name := range slices.Compact(names) {
		totals, err := experimentTotals(s.DB, name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var decisions []db.CandidateDecision
		if err := s.DB.Where("experiment = ?", name).Order("id DESC").Find(&decisions).Error; err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		exp, ok := s.Worker.CandidateExperiments[name]
		var adoption string
		if ok {
			_, adoption = adoptionChange(exp)
		}
		sections = append(sections, experimentSection{Name: name, Config: exp, Removed: !ok, Totals: totals,
			Adoption: adoption, Decisions: decisions})
	}
	s.render(w, r, "experiments.html", map[string]any{"Experiments": sections})
}

var candidateAssessmentVerdicts = []string{"true_positive", "false_positive", "uncertain"}

// candidateAssessmentCreate records a verdict on a candidate-only fingerprint.
// A fingerprint with a finding row is judged on the finding page, where the
// review feeds skill feedback, so it is refused here.
func (s *Server) candidateAssessmentCreate(w http.ResponseWriter, r *http.Request) {
	verdict := r.FormValue("verdict")
	if !slices.Contains(candidateAssessmentVerdicts, verdict) {
		http.Error(w, "verdict must be true_positive, false_positive or uncertain", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseUint(r.FormValue("scan_id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var scan db.Scan
	err = s.DB.Select("id, repository_id, skill_id, candidate_experiment, candidate_of_scan_id, candidate_config_sha256").
		Where("id = ? AND candidate_of_scan_id IS NOT NULL", id).First(&scan).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	c, err := buildCandidateComparison(s.DB, scan)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	fingerprint := r.FormValue("fingerprint")
	i := slices.IndexFunc(c.CandidateOnly, func(row pairRow) bool { return row.Fingerprint == fingerprint })
	if i < 0 {
		http.Error(w, "fingerprint is not among the findings only the candidate reported", http.StatusNotFound)
		return
	}
	if c.CandidateOnly[i].CanonicalID != nil {
		http.Error(w, "this fingerprint has a finding, assess it on the finding page", http.StatusConflict)
		return
	}
	if err := db.SetCandidateAssessment(s.DB, &db.CandidateAssessment{RepositoryID: scan.RepositoryID, Fingerprint: fingerprint,
		Verdict: verdict, Note: r.FormValue("note"), By: r.FormValue("by"), ScanID: scan.ID}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/scans/"+strconv.FormatUint(id, 10)+"#comparison")
}

// adoptionChange returns the model adopting exp sets on its skill and a
// summary of the change. Only an experiment that changed nothing but the model
// is applied: an effort is a runtime-wide setting, a prompt is the skill's
// body, and applying the model alone from a wider experiment would run a
// configuration that was never trialled.
func adoptionChange(exp worker.CandidateExperiment) (model, summary string) {
	if exp.Model != "" && exp.Effort == "" && exp.Prompt == "" {
		return exp.Model, fmt.Sprintf("sets the %s model to %s", exp.Skill, exp.Model)
	}
	var parts []string
	if exp.Model != "" {
		parts = append(parts, fmt.Sprintf("model %s on the %s skill", exp.Model, exp.Skill))
	}
	if exp.Effort != "" {
		parts = append(parts, "effort "+exp.Effort+" in Settings")
	}
	if exp.Prompt != "" {
		parts = append(parts, "the prompt in the "+exp.Skill+" skill")
	}
	return "", "applies nothing: set " + strings.Join(parts, ", ") + " by hand"
}

var errAdoptedSkillGone = errors.New("skill no longer exists")

// candidateDecisionCreate records an adopt or reject decision on an
// experiment's current configuration.
func (s *Server) candidateDecisionCreate(w http.ResponseWriter, r *http.Request) {
	decision := r.FormValue("decision")
	if decision != "adopt" && decision != "reject" {
		http.Error(w, "decision must be adopt or reject", http.StatusBadRequest)
		return
	}
	exp, ok := s.Worker.CandidateExperiments[r.FormValue("experiment")]
	if !ok {
		http.Error(w, "experiment is not configured", http.StatusNotFound)
		return
	}
	if exp.ConfigSHA256 != r.FormValue("config_sha256") {
		http.Error(w, "the experiment's configuration changed since the page was loaded", http.StatusConflict)
		return
	}
	row := db.CandidateDecision{Experiment: exp.Name, ConfigSHA256: exp.ConfigSHA256, Decision: decision}
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if decision == "adopt" {
			var model string
			model, row.Applied = adoptionChange(exp)
			if model != "" {
				res := tx.Model(&db.Skill{}).Where("name = ?", exp.Skill).
					Updates(map[string]any{"Model": model, "Version": gorm.Expr("version + 1")})
				if res.Error != nil {
					return res.Error
				}
				if res.RowsAffected == 0 {
					return errAdoptedSkillGone
				}
			}
		}
		return tx.Create(&row).Error
	})
	if errors.Is(err, errAdoptedSkillGone) {
		http.Error(w, "skill "+exp.Skill+" no longer exists", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, "/experiments")
}
