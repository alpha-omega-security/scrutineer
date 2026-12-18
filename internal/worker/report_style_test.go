package worker

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"scrutineer/internal/db"
	"scrutineer/internal/db/dbtest"
	"scrutineer/internal/ossscanner"
)

func reportStyleWorker(t *testing.T) (*Worker, db.Repository) {
	t.Helper()
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://github.com/example/project", Name: "project"}
	gdb.Create(&repo)
	gdb.Create(&db.Skill{Name: reportStyleSkillName, OutputFile: "report.json", Active: true})
	return &Worker{DB: gdb}, repo
}

func addReportStyleRun(t *testing.T, w *Worker, repoID uint, status db.ScanStatus, report string) uint {
	t.Helper()
	s := db.Scan{RepositoryID: repoID, Kind: JobSkill, SkillName: reportStyleSkillName, Status: status, Report: report}
	if err := w.DB.Create(&s).Error; err != nil {
		t.Fatal(err)
	}
	return s.ID
}

func styleReport(style string) string {
	b, _ := json.Marshal(map[string]any{"style": style, "sampled_issues": 4, "sampled_pull_requests": 3})
	return string(b)
}

// The newest run with a usable style wins. A later failed run, an error report
// or unparseable output does not hide it.
func TestAttachReportStyleStagesLatestUsableStyle(t *testing.T) {
	w, repo := reportStyleWorker(t)
	addReportStyleRun(t, w, repo.ID, db.ScanDone, styleReport("old style"))
	want := addReportStyleRun(t, w, repo.ID, db.ScanDone, styleReport("Lead with the reproduction."))
	addReportStyleRun(t, w, repo.ID, db.ScanDone, `{"error":"too few samples"}`)
	addReportStyleRun(t, w, repo.ID, db.ScanDone, `not json`)
	addReportStyleRun(t, w, repo.ID, db.ScanFailed, styleReport("from a failed run"))

	work := t.TempDir()
	var logged []string
	doc := skillContext{}
	scan := &db.Scan{RepositoryID: repo.ID}
	w.attachReportStyle(work, "", scan, &db.Skill{Name: "disclose"}, &doc, func(e Event) { logged = append(logged, e.Text) })

	got, err := os.ReadFile(filepath.Join(work, reportStyleFile))
	if err != nil || string(got) != "Lead with the reproduction." {
		t.Fatalf("staged style = %q, %v", got, err)
	}
	if doc.Scrutineer.ReportStyleFile != reportStyleFile || doc.Scrutineer.ReportStyleScanID != want {
		t.Fatalf("context = %q from scan %d, want %q from %d", doc.Scrutineer.ReportStyleFile, doc.Scrutineer.ReportStyleScanID, reportStyleFile, want)
	}
	data, err := os.ReadFile(filepath.Join(work, "context.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Scrutineer struct {
			ReportStyleFile   string `json:"report_style_file"`
			ReportStyleScanID uint   `json:"report_style_scan_id"`
		} `json:"scrutineer"`
	}
	if err := json.Unmarshal(data, &stored); err != nil || stored.Scrutineer.ReportStyleFile != reportStyleFile || stored.Scrutineer.ReportStyleScanID != want {
		t.Fatalf("context.json does not record the style: %s, %v", data, err)
	}
	if !strings.Contains(strings.Join(logged, "\n"), "report-style: staged") {
		t.Fatalf("staging not reported: %q", logged)
	}
}

// A maintainer's report guidelines take precedence whenever the project has
// them, including when staging their copy failed and no file was recorded.
func TestAttachReportStyleDefersToMaintainerGuidelines(t *testing.T) {
	w, repo := reportStyleWorker(t)
	addReportStyleRun(t, w, repo.ID, db.ScanDone, styleReport("derived"))
	source := &ossscanner.Source{Origin: "registry", Path: "projects/proj/report_guidelines.md"}
	for name, staged := range map[string]*skillContextOSSScanner{
		"staged":      {Enrollment: ossscanner.Enrollment{ReportGuidelines: source}, ReportGuidelinesFile: "oss_scanner/report_guidelines.md"},
		"copy failed": {Enrollment: ossscanner.Enrollment{ReportGuidelines: source}},
	} {
		work := t.TempDir()
		doc := skillContext{}
		doc.Scrutineer.OSSScanner = staged
		w.attachReportStyle(work, "", &db.Scan{RepositoryID: repo.ID}, &db.Skill{Name: "public-issue"}, &doc, noEmit)
		if doc.Scrutineer.ReportStyleFile != "" {
			t.Errorf("%s: derived style staged although the project has report guidelines", name)
		}
		if _, err := os.Stat(filepath.Join(work, reportStyleFile)); !os.IsNotExist(err) {
			t.Errorf("%s: report_style.md written: %v", name, err)
		}
	}
	// An enrolment without report guidelines still gets the derived style.
	doc := skillContext{}
	doc.Scrutineer.OSSScanner = &skillContextOSSScanner{Enrollment: ossscanner.Enrollment{ThreatModel: source}}
	w.attachReportStyle(t.TempDir(), "", &db.Scan{RepositoryID: repo.ID}, &db.Skill{Name: "public-issue"}, &doc, noEmit)
	if doc.Scrutineer.ReportStyleFile != reportStyleFile {
		t.Error("enrolment without report guidelines did not receive the derived style")
	}
}

// Disabling report-style stops earlier runs' styles from reaching reports.
func TestAttachReportStyleSkipsDisabledSkill(t *testing.T) {
	w, repo := reportStyleWorker(t)
	addReportStyleRun(t, w, repo.ID, db.ScanDone, styleReport("derived"))
	if err := w.DB.Model(&db.Skill{}).Where("name = ?", reportStyleSkillName).Update("active", false).Error; err != nil {
		t.Fatal(err)
	}
	doc := skillContext{}
	w.attachReportStyle(t.TempDir(), "", &db.Scan{RepositoryID: repo.ID}, &db.Skill{Name: "disclose"}, &doc, noEmit)
	if doc.Scrutineer.ReportStyleFile != "" {
		t.Fatal("a disabled report-style skill still staged its earlier style")
	}
}

func TestAttachReportStyleOnlyForReportSkills(t *testing.T) {
	w, repo := reportStyleWorker(t)
	addReportStyleRun(t, w, repo.ID, db.ScanDone, styleReport("derived"))
	for _, name := range []string{verifySkillName, "security-deep-dive", reportStyleSkillName} {
		work := t.TempDir()
		doc := skillContext{}
		w.attachReportStyle(work, "", &db.Scan{RepositoryID: repo.ID}, &db.Skill{Name: name}, &doc, noEmit)
		if doc.Scrutineer.ReportStyleFile != "" {
			t.Errorf("%s received the derived style", name)
		}
	}
	other := db.Repository{URL: "https://github.com/example/other", Name: "other"}
	w.DB.Create(&other)
	doc := skillContext{}
	w.attachReportStyle(t.TempDir(), "", &db.Scan{RepositoryID: other.ID}, &db.Skill{Name: "disclose"}, &doc, noEmit)
	if doc.Scrutineer.ReportStyleFile != "" {
		t.Error("a repository without a report-style run received another repository's style")
	}
}

func TestLatestReportStyleIsCapped(t *testing.T) {
	w, repo := reportStyleWorker(t)
	addReportStyleRun(t, w, repo.ID, db.ScanDone, styleReport(strings.Repeat("é", ossscanner.MaxGuidelinesBytes)))
	style, _, ok := w.latestReportStyle(repo.ID)
	if !ok || len(style) > ossscanner.MaxGuidelinesBytes || !utf8.ValidString(style) {
		t.Fatalf("style length %d, valid UTF-8 %v, ok %v", len(style), utf8.ValidString(style), ok)
	}
}

func TestReportStyleSchema(t *testing.T) {
	schema := loadBundledSchema(t, "../../skills/report-style/schema.json")
	for _, report := range []string{
		styleReport("Lead with the reproduction."),
		`{"style":"Keep it short.","notes":"Only four samples."}`,
		`{"error":"report-style reads github.com repositories only"}`,
		`{"error":"GitHub API: HTTP Error 429","transient":true}`,
	} {
		if detail := ValidateReportSchema(schema, report); detail != "" {
			t.Errorf("valid report %s rejected: %s", report, detail)
		}
	}
	for _, report := range []string{
		`{}`,
		`{"style":""}`,
		`{"style":"ok","severity":"High"}`,
		`{"error":"x","transient":"yes"}`,
		`{"style":"` + strings.Repeat("a", 8001) + `"}`,
	} {
		if ValidateReportSchema(schema, report) == "" {
			t.Errorf("invalid report accepted: %.60s", report)
		}
	}
}

// The sampling script keeps large pastes away from the model: code blocks and
// HTML comments collapse to placeholders, bodies are capped and bots and
// non-GitHub repositories are skipped.
func TestReportStyleSampleScript(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	script, err := filepath.Abs("../../skills/report-style/scripts/sample.py")
	if err != nil {
		t.Fatal(err)
	}
	const check = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("sample", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
body = "## Steps\n<!-- template hint -->\n` + "```" + `\nline1\nline2\n` + "```" + `\n" + "x" * 3000
trimmed = m.trim_body(body)
nested = m.sanitize("a\n` + "````" + `md\n` + "```" + `\ninner\n` + "```" + `\n` + "````" + `\nb\n~~~\nc\n` + "```" + `\nd\n~~~\ne")
heads = m.shape({"number": 1}, "issue", "## Real\n` + "```" + `\n# " + "q" * 30000 + "\n` + "```" + `\n# " + "z" * 30000)["headings"]
print(json.dumps({
    "trimmed": trimmed,
    "nested": nested,
    "unterminated": m.sanitize("a<!-- b\nc"),
    "multiline": m.sanitize("keep\n<!-- hint\nmore -->\nafter"),
    "fenced_comment": m.shape({"number": 1}, "issue", "## H\n` + "```" + `\n<!-- not a comment\n` + "```" + `\n## Next")["headings"],
    "info_backtick": m.sanitize("` + "```" + `js` + "`" + `x` + "```" + `\nplain"),
    "indented_close": m.sanitize("` + "```" + `\ncode\n    ` + "```" + `\nstill code\n` + "```" + `\nout"),
    "heads": heads,
    "repo": m.github_repo("https://github.com/Owner/Name.git"),
    "gitlab": m.github_repo("https://gitlab.com/owner/name"),
    "bot": bool(m.human({"user": {"login": "dependabot[bot]"}, "body": "y" * 200})),
    "short": bool(m.human({"user": {"login": "alice"}, "body": "too short"})),
    "person": bool(m.human({"user": {"login": "alice"}, "body": "y" * 200})),
}))
`
	out, err := exec.Command(python, "-I", "-c", check, script).CombinedOutput()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, out)
	}
	var got struct {
		Trimmed       string   `json:"trimmed"`
		Nested        string   `json:"nested"`
		Unterminated  string   `json:"unterminated"`
		Multiline     string   `json:"multiline"`
		FencedComment []string `json:"fenced_comment"`
		InfoBacktick  string   `json:"info_backtick"`
		IndentedClose string   `json:"indented_close"`
		Heads         []string `json:"heads"`
		Repo          []string `json:"repo"`
		GitLab        []string `json:"gitlab"`
		Bot           bool     `json:"bot"`
		Short         bool     `json:"short"`
		Person        bool     `json:"person"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %s: %v", out, err)
	}
	if !strings.Contains(got.Trimmed, "[code block: 2 lines]") || strings.Contains(got.Trimmed, "line1") ||
		strings.Contains(got.Trimmed, "template hint") || !strings.HasSuffix(got.Trimmed, "[truncated]") ||
		len(got.Trimmed) > 1600 {
		t.Errorf("trimmed body = %q", got.Trimmed)
	}
	// A shorter fence or another fence character does not close a block.
	if got.Nested != "a\n[code block: 3 lines]\nb\n[code block: 3 lines]\ne" {
		t.Errorf("nested fences = %q", got.Nested)
	}
	if got.Unterminated != "a<!-- b\nc" {
		t.Errorf("unterminated comment = %q, want it kept as text", got.Unterminated)
	}
	if strings.Contains(got.Multiline, "hint") || !strings.Contains(got.Multiline, "after") {
		t.Errorf("multi-line comment = %q", got.Multiline)
	}
	// Comment-like text inside a fence is code, so it does not swallow the
	// heading after the fence.
	if len(got.FencedComment) != 2 || got.FencedComment[1] != "Next" {
		t.Errorf("headings around a fenced comment = %q", got.FencedComment)
	}
	if strings.Contains(got.InfoBacktick, "[code block") {
		t.Errorf("a backtick in the info string opened a fence: %q", got.InfoBacktick)
	}
	if got.IndentedClose != "[code block: 3 lines]\nout" {
		t.Errorf("a fence indented four spaces closed the block: %q", got.IndentedClose)
	}
	// Headings come from the sanitized text, each capped.
	if len(got.Heads) != 2 || got.Heads[0] != "Real" || len(got.Heads[1]) != 120 {
		t.Errorf("headings = %d entries, first %q", len(got.Heads), got.Heads)
	}
	if len(got.Repo) != 2 || got.Repo[0] != "Owner" || got.Repo[1] != "Name" || got.GitLab != nil {
		t.Errorf("repo = %v, gitlab = %v", got.Repo, got.GitLab)
	}
	if got.Bot || got.Short || !got.Person {
		t.Errorf("human filter: bot=%v short=%v person=%v", got.Bot, got.Short, got.Person)
	}
}

// doSkill stages the style for a real disclose run and records it in the
// skill directory's context.json, which is the copy the harness reads.
func TestDiscloseScanStagesReportStyleThroughDoSkill(t *testing.T) {
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://github.com/example/project", Name: "project"}
	skill := db.Skill{Name: "disclose", Body: "disclose", OutputFile: "report.json", Active: true}
	style := db.Skill{Name: reportStyleSkillName, Body: "report-style", OutputFile: "report.json", Active: true}
	for _, row := range []any{&repo, &skill, &style} {
		if err := gdb.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	w := &Worker{DB: gdb, DataDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w.PrepareRepoSrc = stubPrepareRepoSrc
	styleScan := addReportStyleRun(t, w, repo.ID, db.ScanDone, styleReport("Lead with the reproduction."))
	ran := false
	w.Runner = pocTestRunner{run: func(job SkillJob) SkillResult {
		ran = true
		style, err := os.ReadFile(filepath.Join(job.WorkRoot, reportStyleFile))
		if err != nil || string(style) != "Lead with the reproduction." {
			t.Errorf("staged style = %q, %v", style, err)
		}
		data, err := os.ReadFile(filepath.Join(fakeRunner{}.SkillDir(job.WorkRoot, job.Name), "context.json"))
		if err != nil {
			t.Errorf("skill dir context.json: %v", err)
			return SkillResult{Report: "{}"}
		}
		var stored struct {
			Scrutineer struct {
				ScanID            uint   `json:"scan_id"`
				ReportStyleFile   string `json:"report_style_file"`
				ReportStyleScanID uint   `json:"report_style_scan_id"`
			} `json:"scrutineer"`
		}
		if err := json.Unmarshal(data, &stored); err != nil {
			t.Errorf("context.json: %v", err)
		}
		if stored.Scrutineer.ReportStyleFile != reportStyleFile || stored.Scrutineer.ReportStyleScanID != styleScan ||
			stored.Scrutineer.ScanID != job.ScanID {
			t.Errorf("skill dir context.json = %s", data)
		}
		return SkillResult{Report: "{}"}
	}}
	scan := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued, SkillID: &skill.ID}
	runPoCTestJob(t, w, &scan)
	if !ran {
		t.Fatalf("runner not invoked, status=%s: %s", scan.Status, scan.Error)
	}
}

func TestParseReportStyleOutput(t *testing.T) {
	if err := parseReportStyleOutput(`{"error":"GitHub API: HTTP Error 403: rate limit exceeded","transient":true}`); err == nil ||
		!strings.Contains(err.Error(), "rate limit exceeded") {
		t.Fatalf("transient error = %v, want the scan to fail", err)
	}
	for _, report := range []string{
		styleReport("Lead with the reproduction."),
		`{"error":"report-style reads github.com repositories only"}`,
		`{"error":"GitHub API: HTTP Error 404: Not Found","transient":false}`,
		`not json`,
	} {
		if err := parseReportStyleOutput(report); err != nil {
			t.Errorf("%s failed the scan: %v", report, err)
		}
	}
}

// A rate-limited run fails, so the next triage enqueues report-style again
// instead of waiting for a new commit. A permanent error still finishes done.
func TestReportStyleScanStatusFollowsTransientErrors(t *testing.T) {
	for _, tc := range []struct {
		report string
		want   db.ScanStatus
	}{
		{`{"error":"GitHub API: HTTP Error 429: Too Many Requests","transient":true}`, db.ScanFailed},
		{`{"error":"GitHub API: HTTP Error 404: Not Found","transient":false}`, db.ScanDone},
		{`{"error":"report-style reads github.com repositories only"}`, db.ScanDone},
	} {
		gdb := dbtest.Open(t)
		repo := db.Repository{URL: "https://github.com/example/project", Name: "project"}
		skill := db.Skill{Name: reportStyleSkillName, Body: "report-style", OutputFile: "report.json", OutputKind: "report_style", Active: true}
		for _, row := range []any{&repo, &skill} {
			if err := gdb.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
		w := &Worker{DB: gdb, DataDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		w.PrepareRepoSrc = stubPrepareRepoSrc
		w.Runner = pocTestRunner{run: func(SkillJob) SkillResult { return SkillResult{Report: tc.report} }}
		scan := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanQueued, SkillID: &skill.ID}
		runPoCTestJob(t, w, &scan)
		if scan.Status != tc.want {
			t.Errorf("%s: status %s (%s), want %s", tc.report, scan.Status, scan.Error, tc.want)
		}
	}
}

// The script marks a rate limit, a server error and a network failure as
// transient. A missing repository and a non-GitHub host are not.
func TestReportStyleSampleScriptClassifiesGitHubFailures(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	script, err := filepath.Abs("../../skills/report-style/scripts/sample.py")
	if err != nil {
		t.Fatal(err)
	}
	const check = `
import importlib.util, io, json, os, sys, tempfile, urllib.error
spec = importlib.util.spec_from_file_location("sample", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def run(url, exc):
    os.chdir(tempfile.mkdtemp())
    with open("context.json", "w") as f:
        json.dump({"repository": {"url": url}}, f)
    def fail(path):
        raise exc
    m.get = fail
    code = m.main()
    with open("samples.json") as f:
        out = json.load(f)
    return {"code": code, "error": out.get("error", ""), "transient": out.get("transient")}

def http(code):
    return urllib.error.HTTPError("https://api.github.com/x", code, "status", {}, io.BytesIO(b""))

gh = "https://github.com/o/r"
print(json.dumps({
    "403": run(gh, http(403)),
    "429": run(gh, http(429)),
    "500": run(gh, http(502)),
    "network": run(gh, urllib.error.URLError("connection refused")),
    "timeout": run(gh, TimeoutError("timed out")),
    "404": run(gh, http(404)),
    "gitlab": run("https://gitlab.com/o/r", http(403)),
}))
`
	out, err := exec.Command(python, "-I", "-c", check, script).CombinedOutput()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, out)
	}
	var got map[string]struct {
		Code      int    `json:"code"`
		Error     string `json:"error"`
		Transient *bool  `json:"transient"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode %s: %v", out, err)
	}
	for name, want := range map[string]bool{"403": true, "429": true, "500": true, "network": true, "timeout": true, "404": false} {
		r := got[name]
		if r.Code != 0 || r.Error == "" || r.Transient == nil || *r.Transient != want {
			t.Errorf("%s: code %d, error %q, transient %v; want transient=%v", name, r.Code, r.Error, r.Transient, want)
		}
	}
	if g := got["gitlab"]; g.Transient != nil || !strings.Contains(g.Error, "github.com repositories only") {
		t.Errorf("non-GitHub host = %+v, want a permanent error", g)
	}
}
