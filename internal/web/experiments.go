package web

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"

	"gorm.io/gorm"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

type experimentSection struct {
	Name    string
	Config  worker.CandidateExperiment
	Removed bool
	Totals  []experimentTotal
}

// experiments lists every configured experiment plus every name still on a
// scan row, so an experiment removed from the config keeps its history.
func (s *Server) experiments(w http.ResponseWriter, r *http.Request) {
	var names []string
	if err := s.DB.Model(&db.Scan{}).Where("candidate_experiment != ''").
		Distinct("candidate_experiment").Pluck("candidate_experiment", &names).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	names = append(names, slices.Collect(maps.Keys(s.Worker.CandidateExperiments))...)
	slices.Sort(names)
	var sections []experimentSection
	for _, name := range slices.Compact(names) {
		totals, err := experimentTotals(s.DB, name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		exp, ok := s.Worker.CandidateExperiments[name]
		sections = append(sections, experimentSection{Name: name, Config: exp, Removed: !ok, Totals: totals})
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
	rows := slices.Concat(c.Both, c.CandidateOnly)
	i := slices.IndexFunc(rows, func(row pairRow) bool { return row.Fingerprint == fingerprint })
	if i < 0 {
		http.Error(w, "fingerprint is not in the candidate's report", http.StatusNotFound)
		return
	}
	if rows[i].CanonicalID != nil {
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
