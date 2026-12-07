package web

import (
	"net/http"
	"slices"

	"scrutineer/internal/db"
)

// lifecycleStep is one state on the finding page's progress line.
type lifecycleStep struct {
	Name  string
	State string // done | current | todo
}

var offTrackLifecycles = []db.FindingLifecycle{db.FindingRejected, db.FindingDuplicate, db.FindingNotSecurity}

// findingLifecycleSteps lays the main track out up to the finding's status.
// Rejected, duplicate and not_security findings left the track, so they get
// no line.
func findingLifecycleSteps(status db.FindingLifecycle) []lifecycleStep {
	if slices.Contains(offTrackLifecycles, status) || !slices.Contains(db.FindingLifecycles, status) {
		return nil
	}
	steps := make([]lifecycleStep, 0, len(db.FindingLifecycles))
	state := "done"
	for _, s := range db.FindingLifecycles {
		if slices.Contains(offTrackLifecycles, s) {
			continue
		}
		if s == status {
			steps = append(steps, lifecycleStep{Name: string(s), State: "current"})
			state = "todo"
			continue
		}
		steps = append(steps, lifecycleStep{Name: string(s), State: state})
	}
	return steps
}

const lifecycleGuideTitle = "How findings move"

// findingLifecycleGuide renders the static diagram of finding statuses and
// the transitions between them.
func (s *Server) findingLifecycleGuide(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "finding_lifecycle.html", map[string]any{pageTitleKey: lifecycleGuideTitle})
}
