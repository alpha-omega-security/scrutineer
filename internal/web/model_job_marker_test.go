package web

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// modelJobRoutes lists every POST route whose handler queues a scan or model
// job. A button that submits to one must carry data-model-job and render the
// model_job_marker partial. Add new scan-queuing routes here.
//
// Segments written as {x} match a template placeholder. A route with a
// requires field only counts for forms that also hold that hidden input, so
// the org import preview (which queues nothing) stays unmarked.
var modelJobRoutes = []struct {
	path     string
	requires string
}{
	{path: "/repositories"},
	{path: "/repositories/bulk"},
	{path: "/repositories/org", requires: "confirm"},
	{path: "/repositories/{id}/scan"},
	{path: "/repositories/{id}/scan-all"},
	{path: "/repositories/{id}/skill-scan"},
	{path: "/repositories/{id}/verify-all"},
	{path: "/repositories/{id}/threat-model/run"},
	{path: "/repositories/{id}/validate-fix"},
	{path: "/investigations"},
	{path: "/scans/{id}/retry"},
	{path: "/scans/{id}/resume"},
	{path: "/scans/retry-failed"},
	{path: "/scans/resume-paused"},
	{path: "/findings/{id}/verify"},
	{path: "/findings/{id}/critic"},
	{path: "/findings/{id}/disclose"},
	{path: "/findings/{id}/public-issue"},
	{path: "/findings/{id}/mitigate"},
	{path: "/findings/{id}/patch"},
	{path: "/findings/{id}/reattack"},
	{path: "/findings/{id}/exposure"},
	{path: "/sboms/{id}/confirm"},
	{path: "/sboms/{id}/resolve"},
	{path: "/conversations/{id}/messages"},
	{path: "/findings/{id}/conversations"},
	{path: "/repositories/{id}/conversations"},
	{path: "/dependencies/{id}/scan"},
	{path: "/dependents/{id}/scan"},
}

// saveOnlyRoutes only write the database, so their buttons must stay unmarked.
// The org import preview (no confirm field) is checked the same way.
var saveOnlyRoutes = []string{
	"/findings/{id}/status",
	"/findings/{id}/notes",
	"/findings/{id}/labels",
	"/findings/{id}/disclosure-draft",
	"/repositories/{id}/schedule",
	"/scans/{id}/cancel",
	"/scans/pause-queued",
	"/repositories/{id}/ecosystems/refresh",
}

var (
	templateAction = regexp.MustCompile(`\{\{[^}]*\}\}`)
	markerAction   = regexp.MustCompile(`\{\{\s*template\s+"model_job_marker"\s*\}\}`)
)

const markerElement = "model-job-marker"

func routeRegexp(path string) *regexp.Regexp {
	quoted := regexp.QuoteMeta(path)
	quoted = regexp.MustCompile(`\\\{[a-z_]+\\\}`).ReplaceAllString(quoted, `\{\}`)
	return regexp.MustCompile(`^` + quoted + `(\{\})?$`)
}

// normalizeTarget turns a template URL into a comparable path: placeholders
// become {} and the query string is dropped.
func normalizeTarget(raw string) string {
	raw = templateAction.ReplaceAllString(raw, "{}")
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw)
}

type submitter struct {
	file       string
	label      string
	ariaLabel  string
	targets    []string
	marked     bool
	optedOut   bool
	hasMarker  bool
	formFields map[string]bool
}

func attrMap(tok html.Token) map[string]string {
	m := map[string]string{}
	for _, a := range tok.Attr {
		m[a.Key] = a.Val
	}
	return m
}

// walker tracks the enclosing form and open button while tokenizing.
type walker struct {
	file    string
	form    map[string]string
	fields  map[string]bool
	current *submitter
	out     []submitter
}

func (w *walker) start(tok html.Token) {
	attrs := attrMap(tok)
	switch tok.Data {
	case "form":
		w.form, w.fields = attrs, map[string]bool{}
	case "input":
		if name := attrs["name"]; name != "" && w.fields != nil {
			w.fields[name] = true
		}
	case "button":
		w.current = newSubmitter(w.file, attrs, w.form, w.fields)
	case markerElement:
		if w.current != nil {
			w.current.hasMarker = true
		}
	}
}

func (w *walker) end(tok html.Token) {
	switch tok.Data {
	case "form":
		w.form, w.fields = nil, nil
	case "button":
		if w.current != nil {
			w.out = append(w.out, *w.current)
			w.current = nil
		}
	}
}

// collectSubmitters returns every button in the template source along with
// the URLs it can post to and whether it carries the marker.
func collectSubmitters(t *testing.T, file, src string) []submitter {
	t.Helper()
	src = markerAction.ReplaceAllString(src, "<"+markerElement+"></"+markerElement+">")
	// Template actions can hold quotes, which would end an attribute early.
	src = templateAction.ReplaceAllString(src, "{}")

	w := &walker{file: file}
	z := html.NewTokenizer(strings.NewReader(src))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if err := z.Err(); err != io.EOF {
				t.Fatalf("%s: %v", file, err)
			}
			return w.out
		}
		tok := z.Token()
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			w.start(tok)
		case html.EndTagToken:
			w.end(tok)
		case html.TextToken:
			if w.current != nil && w.current.label == "" {
				w.current.label = strings.Join(strings.Fields(tok.Data), " ")
			}
		}
	}
}

func newSubmitter(file string, attrs, form map[string]string, fields map[string]bool) *submitter {
	s := &submitter{file: file, formFields: fields}
	_, s.marked = attrs["data-model-job"]
	// data-no-model-job marks a branch that posts to a model job route but
	// queues nothing, such as Re-resolve on a generated SBOM.
	_, s.optedOut = attrs["data-no-model-job"]
	s.ariaLabel = attrs["aria-label"]
	if attrs["formmethod"] == "dialog" {
		return s
	}
	own := []string{attrs["formaction"], attrs["hx-post"]}
	for _, u := range own {
		if u != "" {
			s.targets = append(s.targets, normalizeTarget(u))
		}
	}
	// A plain submit button inherits the form's action.
	if len(s.targets) == 0 && form != nil && attrs["type"] != "button" {
		for _, u := range []string{form["action"], form["hx-post"]} {
			if u != "" {
				s.targets = append(s.targets, normalizeTarget(u))
			}
		}
	}
	return s
}

func (s submitter) String() string {
	return fmt.Sprintf("%s button %q posting to %v", s.file, s.label, s.targets)
}

func templateSources(t *testing.T) map[string]string {
	t.Helper()
	entries, err := tmplFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		b, err := tmplFS.ReadFile("templates/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

func TestModelJobButtonsAreMarked(t *testing.T) {
	routes := make([]*regexp.Regexp, len(modelJobRoutes))
	for i, r := range modelJobRoutes {
		routes[i] = routeRegexp(r.path)
	}
	checked := 0
	for file, src := range templateSources(t) {
		for _, b := range collectSubmitters(t, file, src) {
			for i, r := range modelJobRoutes {
				if b.optedOut || !targetsRoute(b, routes[i], r.requires) {
					continue
				}
				checked++
				if !b.marked {
					t.Errorf("%s queues a scan but lacks data-model-job", b)
				}
				if !b.hasMarker {
					t.Errorf("%s queues a scan but lacks the model_job_marker partial", b)
				}
				// An aria-label replaces the button text, hiding the marker's
				// visually hidden warning from screen readers.
				if b.ariaLabel != "" && !strings.Contains(b.ariaLabel, "model tokens") {
					t.Errorf("%s has aria-label %q without the token warning", b, b.ariaLabel)
				}
			}
		}
	}
	// Guards against the walker silently matching nothing.
	if checked < 25 {
		t.Errorf("only %d scan-queuing buttons found, the template walk looks broken", checked)
	}
}

func targetsRoute(b submitter, re *regexp.Regexp, requires string) bool {
	if requires != "" && !b.formFields[requires] {
		return false
	}
	for _, target := range b.targets {
		if re.MatchString(target) {
			return true
		}
	}
	return false
}

func TestSaveOnlyButtonsAreNotMarked(t *testing.T) {
	routes := make([]*regexp.Regexp, len(saveOnlyRoutes))
	for i, r := range saveOnlyRoutes {
		routes[i] = routeRegexp(r)
	}
	orgImport := routeRegexp("/repositories/org")
	checked := 0
	for file, src := range templateSources(t) {
		for _, b := range collectSubmitters(t, file, src) {
			if targetsRoute(b, orgImport, "") && !b.formFields["confirm"] {
				checked++
				if b.marked || b.hasMarker {
					t.Errorf("%s only previews an org import but is marked as a model job", b)
				}
			}
			for _, re := range routes {
				if !targetsRoute(b, re, "") {
					continue
				}
				checked++
				if b.marked || b.hasMarker {
					t.Errorf("%s only writes the database but is marked as a model job", b)
				}
			}
		}
	}
	if checked < 5 {
		t.Errorf("only %d save-only buttons found, the template walk looks broken", checked)
	}
}
