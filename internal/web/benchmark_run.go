package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

// benchmarkCandidateSlots is how many candidate rows the launch form shows.
const benchmarkCandidateSlots = 3

type benchmarkCandidate struct{ Model, Effort string }

type benchmarkLaunch struct {
	repos      []db.Repository
	refs       map[uint]string
	skills     []uint
	candidates []benchmarkCandidate
	runs       int
}

// benchmarkEfforts leaves out the levels the running backend lowers before
// calling its CLI, since the scan row would record a level the run did not use.
func (s *Server) benchmarkEfforts() []Effort {
	h, err := worker.HarnessByName(s.Backend)
	if err != nil {
		return Efforts
	}
	var out []Effort
	for _, e := range Efforts {
		if worker.CappedEffort(h, e.Value) == e.Value {
			out = append(out, e)
		}
	}
	return out
}

// benchmarkDefaultEffort is the level the running backend actually uses for
// the default, which benchmarkEfforts offers even when the default is not.
func (s *Server) benchmarkDefaultEffort() string {
	h, err := worker.HarnessByName(s.Backend)
	if err != nil {
		return s.DefaultEffort()
	}
	return worker.CappedEffort(h, s.DefaultEffort())
}

func (s *Server) benchmarkRun(w http.ResponseWriter, r *http.Request) {
	launch, err := s.parseBenchmarkLaunch(r)
	if err != nil {
		setFlash(w, Flash{Category: errorKey, Title: "Benchmark not started", Description: err.Error()})
		s.redirect(w, r, "/benchmark")
		return
	}
	queued := 0
	for range launch.runs {
		for _, c := range launch.candidates {
			for _, repo := range launch.repos {
				for _, skillID := range launch.skills {
					if _, err := s.enqueueSkillWith(r.Context(), repo.ID, skillID, ScanOpts{Model: c.Model, Effort: c.Effort, Ref: launch.refs[repo.ID]}); err != nil {
						setFlash(w, Flash{Category: errorKey, Title: fmt.Sprintf("Benchmark stopped after %d queued scans", queued), Description: fmt.Sprintf("%s: %v", repo.Name, err)})
						s.redirect(w, r, "/benchmark")
						return
					}
					queued++
				}
			}
		}
	}
	setFlash(w, Flash{Category: successKey, Title: fmt.Sprintf("Queued %d benchmark scans", queued)})
	s.redirect(w, r, "/benchmark")
}

// parseBenchmarkLaunch refuses the whole launch on any unusable input, so a
// comparison never starts with part of its candidates or inputs.
func (s *Server) parseBenchmarkLaunch(r *http.Request) (benchmarkLaunch, error) {
	var l benchmarkLaunch
	if err := r.ParseForm(); err != nil {
		return l, err
	}
	runs, err := strconv.Atoi(r.FormValue("runs"))
	if err != nil || runs < 1 || runs > benchmarkConfigScanCap {
		return l, fmt.Errorf("runs must be a whole number from 1 to %d", benchmarkConfigScanCap)
	}
	l.runs = runs

	repoIDs, err := formIDs(r.Form["repo"])
	if err != nil {
		return l, err
	}
	if len(repoIDs) == 0 {
		return l, errors.New("select at least one repository")
	}
	if err := s.DB.Select("id, name, url, federation_opt_out_at").Where("id IN ?", repoIDs).
		Where("id IN (?)", s.DB.Model(&db.ExpectedFinding{}).Select("repository_id")).
		Order("name, id").Find(&l.repos).Error; err != nil {
		return l, err
	}
	for _, id := range repoIDs {
		if !slices.ContainsFunc(l.repos, func(repo db.Repository) bool { return repo.ID == id }) {
			return l, fmt.Errorf("repository %d has no expected findings", id)
		}
	}
	l.refs = map[uint]string{}
	for _, repo := range l.repos {
		if repo.FederationOptedOut() {
			return l, fmt.Errorf("%s: %w", repo.Name, ErrRepoFederationOptOut)
		}
		ref := strings.TrimSpace(r.FormValue(fmt.Sprintf("ref_%d", repo.ID)))
		if err := worker.ValidateGitRef(ref); err != nil {
			return l, fmt.Errorf("%s: %w", repo.Name, err)
		}
		l.refs[repo.ID] = ref
	}

	skillIDs, err := formIDs(r.Form["skill"])
	if err != nil {
		return l, err
	}
	if len(skillIDs) == 0 {
		return l, errors.New("select at least one skill")
	}
	if err := s.DB.Model(&db.Skill{}).Where("id IN ? AND active = ?", skillIDs, true).Order("name, id").Pluck("id", &l.skills).Error; err != nil {
		return l, err
	}
	for _, id := range skillIDs {
		if !slices.Contains(l.skills, id) {
			return l, fmt.Errorf("skill %d is not an active skill", id)
		}
	}

	if l.candidates, err = s.parseBenchmarkCandidates(r.Form["model"], r.Form["effort"]); err != nil {
		return l, err
	}

	if total := l.runs * len(l.candidates) * len(l.repos) * len(l.skills); total > benchmarkConfigScanCap {
		return l, fmt.Errorf("this launch would queue %d scans and the comparison reads the latest %d", total, benchmarkConfigScanCap)
	}
	for _, repo := range l.repos {
		for _, skillID := range l.skills {
			if _, _, err := s.skillEnqueuePreflight(repo, skillID, ScanOpts{}); err != nil {
				return l, fmt.Errorf("%s: %w", repo.Name, err)
			}
		}
	}
	return l, nil
}

func (s *Server) parseBenchmarkCandidates(models, efforts []string) ([]benchmarkCandidate, error) {
	supported := s.benchmarkEfforts()
	var out []benchmarkCandidate
	for i, model := range models {
		if model = strings.TrimSpace(model); model == "" {
			continue
		}
		if !ValidModel(model) {
			return nil, fmt.Errorf("model %q is not offered by the %s backend", model, s.Backend)
		}
		c := benchmarkCandidate{Model: model}
		if i < len(efforts) {
			c.Effort = efforts[i]
		}
		if !slices.ContainsFunc(supported, func(e Effort) bool { return e.Value == c.Effort }) {
			return nil, fmt.Errorf("effort %q is not supported by the %s backend", c.Effort, s.Backend)
		}
		if slices.Contains(out, c) {
			return nil, fmt.Errorf("candidate %s at %s effort is listed twice", c.Model, c.Effort)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("add at least one candidate")
	}
	return out, nil
}

func formIDs(values []string) ([]uint, error) {
	ids := make([]uint, 0, len(values))
	for _, v := range values {
		id, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid id %q", v)
		}
		if !slices.Contains(ids, uint(id)) {
			ids = append(ids, uint(id))
		}
	}
	return ids, nil
}
