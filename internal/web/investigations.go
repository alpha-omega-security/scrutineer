package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

const investigateSkillName = "investigate"

const investigationTitle = "Investigate a report"

const maxInvestigationBytes = 64 << 10

func (s *Server) investigationNew(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "investigation_new.html", map[string]any{pageTitleKey: investigationTitle})
}

func (s *Server) investigationCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, importMaxBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Could not read report", http.StatusBadRequest)
		return
	}
	data := map[string]any{pageTitleKey: investigationTitle, "URL": r.PostForm.Get("url"), "Ref": r.PostForm.Get("ref"), "Report": r.PostForm.Get("report")}
	fail := func(message string, status int) {
		data["Error"] = message
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		s.render(w, r, "investigation_new.html", data)
	}
	report := r.PostForm.Get("report")
	if strings.TrimSpace(report) == "" || len(report) > maxInvestigationBytes || !utf8.ValidString(report) {
		fail("Enter a report of up to 64 KB of UTF-8 text.", http.StatusUnprocessableEntity)
		return
	}
	input, err := ParseRepoInput(r.PostForm.Get("url"))
	if err != nil {
		fail(err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if ref := strings.TrimSpace(r.PostForm.Get("ref")); ref != "" {
		input.Branch = ref
	}
	if err := worker.ValidateGitRef(input.Branch); err != nil {
		fail(err.Error(), http.StatusUnprocessableEntity)
		return
	}
	var skill db.Skill
	if err := s.DB.Where("name = ? AND active = ?", investigateSkillName, true).First(&skill).Error; err != nil {
		fail("The investigate skill is unavailable. Load the bundled skills and try again.", http.StatusServiceUnavailable)
		return
	}
	repo, err := s.ensureImportRepo(input.CloneURL)
	if err != nil {
		fail(err.Error(), http.StatusUnprocessableEntity)
		return
	}
	scanID, err := s.enqueueSkillWith(r.Context(), repo.ID, skill.ID, ScanOpts{
		Ref: input.Branch, SubPath: input.SubPath, ImportPayload: []byte(report),
	})
	if err != nil {
		fail(err.Error(), http.StatusUnprocessableEntity)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/scans/%d", scanID))
}

type investigationReport struct {
	Notes       string                    `json:"notes"`
	Assessments []investigationAssessment `json:"assessments"`
	CitedCode   []investigationCitedCode  `json:"cited_code"`
	Policy      *investigationPolicy      `json:"policy"`
}

type investigationCitedCode struct {
	Reference   string `json:"reference"`
	Path        string `json:"path"`
	Symbol      string `json:"symbol"`
	Line        int    `json:"line"`
	Status      string `json:"status"`
	CurrentPath string `json:"current_path"`
	CurrentLine int    `json:"current_line"`
	ChangedBy   string `json:"changed_by"`
	Detail      string `json:"detail"`
}

type investigationPolicy struct {
	Files      []string                       `json:"files"`
	Outcome    string                         `json:"outcome"`
	Summary    string                         `json:"summary"`
	Exclusions []investigationPolicyExclusion `json:"exclusions"`
}

type investigationPolicyExclusion struct {
	Statement string `json:"statement"`
	Source    string `json:"source"`
	Claim     string `json:"claim"`
}

var citedCodeStatusLabels = map[string]string{
	"found":     "Found",
	"moved":     "Moved",
	"changed":   "Changed",
	"not_found": "Not found",
}

var policyOutcomeLabels = map[string]string{
	"no_policy":       "No security policy",
	"in_scope":        "In scope",
	"may_be_excluded": "May be excluded",
	"excluded":        "Excluded",
}

func (c investigationCitedCode) StatusLabel() string {
	if label, ok := citedCodeStatusLabels[c.Status]; ok {
		return label
	}
	return c.Status
}

func (c investigationCitedCode) Cited() string {
	switch {
	case c.Path != "" && c.Line > 0:
		return fmt.Sprintf("%s:%d", c.Path, c.Line)
	case c.Path != "" && c.Symbol != "":
		return c.Path + " " + c.Symbol
	case c.Path != "":
		return c.Path
	}
	return c.Reference
}

func (c investigationCitedCode) CurrentLocation() string {
	if c.Path == "" {
		return ""
	}
	switch c.Status {
	case "found":
		if c.Line > 0 {
			return fmt.Sprintf("%s:%d", c.Path, c.Line)
		}
		return c.Path
	case "moved":
		path := c.Path
		if c.CurrentPath != "" {
			path = c.CurrentPath
		}
		return fmt.Sprintf("%s:%d", path, c.CurrentLine)
	}
	return ""
}

func (p investigationPolicy) OutcomeLabel() string {
	if label, ok := policyOutcomeLabels[p.Outcome]; ok {
		return label
	}
	return p.Outcome
}

type investigationAssessment struct {
	Claim    string `json:"claim"`
	Outcome  string `json:"outcome"`
	Evidence string `json:"evidence"`
}

func scanInvestigationReport(scan db.Scan) *investigationReport {
	if scan.SkillName != investigateSkillName || scan.Report == "" {
		return nil
	}
	var report investigationReport
	// A mistyped field, such as a line range, leaves the rest of the report readable.
	var typeErr *json.UnmarshalTypeError
	if err := json.Unmarshal([]byte(scan.Report), &report); err != nil && !errors.As(err, &typeErr) {
		return nil
	}
	return &report
}
