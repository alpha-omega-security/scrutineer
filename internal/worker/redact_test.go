package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"scrutineer/internal/db"
	"scrutineer/internal/db/dbtest"
)

const redactTestToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newRedactEmitter(t *testing.T, token string) (*db.Scan, *[]string, func(Event), func()) {
	t.Helper()
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/x", Name: "x"}
	gdb.Create(&repo)
	scan := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanRunning, APIToken: token}
	gdb.Create(&scan)
	var published []string
	w := &Worker{
		DB:      gdb,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnEvent: func(_, _ uint, _, data string) { published = append(published, data) },
	}
	emit, snapshot := w.scanEmitter(&scan)
	return &scan, &published, emit, snapshot
}

func TestScanEmitter_redactsScanToken(t *testing.T) {
	scan, published, emit, snapshot := newRedactEmitter(t, redactTestToken)

	emit(Event{Kind: KindText, Text: `curl -sS -H "Authorization: Bearer ` + redactTestToken + `" http://host.docker.internal:8081/api/repositories/5`})
	emit(Event{Kind: KindText, Text: `B="http://host.docker.internal:8081/api"; T="` + redactTestToken + `"`})
	snapshot()

	if strings.Contains(scan.Log, redactTestToken) {
		t.Errorf("scan.Log leaks the scan token: %q", scan.Log)
	}
	if strings.Count(scan.Log, "[redacted]") != 2 {
		t.Errorf("scan.Log should hold two [redacted] markers: %q", scan.Log)
	}
	if len(*published) != 2 {
		t.Fatalf("published %d lines, want 2", len(*published))
	}
	for _, line := range *published {
		if strings.Contains(line, redactTestToken) || !strings.Contains(line, "[redacted]") {
			t.Errorf("published line not redacted: %q", line)
		}
	}
}

func TestScanEmitter_redactsAfterTokenCleared(t *testing.T) {
	gdb := dbtest.Open(t)
	scan := db.Scan{APIToken: redactTestToken}
	w := &Worker{DB: gdb, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	emit, snapshot := w.scanEmitter(&scan)
	scan.APIToken = ""

	emit(Event{Kind: KindText, Text: "T=" + redactTestToken})
	snapshot()

	if strings.Contains(scan.Log, redactTestToken) {
		t.Errorf("token leaked after the scan cleared it: %q", scan.Log)
	}
}

func TestScanEmitter_redactsModelProxyToken(t *testing.T) {
	scan, _, emit, snapshot := newRedactEmitter(t, "")
	proxy := modelProxyTokenPrefix + redactTestToken

	emit(Event{Kind: KindText, Text: "ANTHROPIC_AUTH_TOKEN=" + proxy})
	snapshot()

	if strings.Contains(scan.Log, proxy) || !strings.Contains(scan.Log, "[redacted]") {
		t.Errorf("model proxy token not redacted: %q", scan.Log)
	}
}

func TestRedactText(t *testing.T) {
	proxy := modelProxyTokenPrefix + redactTestToken
	got := redactText("a "+redactTestToken+" b "+proxy+" c", []string{"", redactTestToken})
	if want := "a [redacted] b [redacted] c"; got != want {
		t.Errorf("redactText = %q, want %q", got, want)
	}
	if got := redactText("unchanged", []string{""}); got != "unchanged" {
		t.Errorf("empty credential must be ignored, got %q", got)
	}
}

func TestRedactText_overlappingCredentials(t *testing.T) {
	inner := "key-0123456789abcdef"
	auth := `{"key":"key-0123456789abcdef","refresh":"refresh-0123456789abcdef"}`
	got := redactText("auth="+auth+" end", []string{inner, auth})
	if want := "auth=[redacted] end"; got != want {
		t.Errorf("nested credentials: got %q, want %q", got, want)
	}
	if strings.Contains(got, "refresh-0123456789abcdef") || strings.Contains(got, inner) {
		t.Errorf("part of the auth content survived: %q", got)
	}

	got = redactText("x abcdefghijklmnopqrstuvwxyz y", []string{"abcdefghijklmnop", "klmnopqrstuvwxyz"})
	if want := "x [redacted] y"; got != want {
		t.Errorf("partial overlap: got %q, want %q", got, want)
	}

	got = redactText("a SECRET-AAAAAAAAAAAA b SECRET-BBBBBBBBBBBB c", []string{"SECRET-AAAAAAAAAAAA", "SECRET-BBBBBBBBBBBB"})
	if want := "a [redacted] b [redacted] c"; got != want {
		t.Errorf("separate credentials: got %q, want %q", got, want)
	}
}

func TestScanCredentials_envSuffixes(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-value-0123456789")
	t.Setenv("DB_PASSWORD", "db-password-value-0123456789")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIA-not-a-secret-0123456789")

	got := scanCredentials(&db.Scan{})
	for _, want := range []string{"aws-secret-value-0123456789", "db-password-value-0123456789"} {
		if !slices.Contains(got, want) {
			t.Errorf("scanCredentials missing %q", want)
		}
	}
	if slices.Contains(got, "AKIA-not-a-secret-0123456789") {
		t.Error("scanCredentials must not include AWS_ACCESS_KEY_ID")
	}
}

func TestScanEmitter_redactsToolCommandAcrossTruncation(t *testing.T) {
	scan, published, emit, snapshot := newRedactEmitter(t, redactTestToken)
	prefix := `curl -sS -H "Authorization: Bearer `
	// Place the token so it straddles the 300 byte cut FormatEvent applies.
	pad := strings.Repeat("x", 280-len(prefix))
	cmd := pad + prefix + redactTestToken + `" http://host.docker.internal:8081/api/repositories/5/ecosystems/advisories/raw`

	emit(Event{Kind: KindTool, Tool: "Bash", Text: cmd})
	snapshot()

	leak := redactTestToken[:16]
	if strings.Contains(scan.Log, leak) {
		t.Errorf("scan.Log leaks part of the scan token: %q", scan.Log)
	}
	if len(*published) != 1 || strings.Contains((*published)[0], leak) {
		t.Errorf("published line leaks part of the scan token: %q", *published)
	}
}

func TestFinishScan_redactsRunnerError(t *testing.T) {
	scan := db.Scan{APIToken: redactTestToken}
	err := errors.New(`runner failed: curl -H "Authorization: Bearer ` + redactTestToken + `"`)

	finishScan(context.Background(), &scan, "", err, 0, "", func(Event) {})

	if scan.Status != db.ScanFailed {
		t.Fatalf("status = %q, want %q", scan.Status, db.ScanFailed)
	}
	if strings.Contains(scan.Error, redactTestToken) || !strings.Contains(scan.Error, "[redacted]") {
		t.Errorf("scan.Error not redacted: %q", scan.Error)
	}
}

func TestScanEmitter_redactsJSONEscapedCredential(t *testing.T) {
	secret := `pa"ss\\word-0123456789abcdef`
	t.Setenv("REDACT_TEST_PASSWORD", secret)
	escaped := `pa\"ss\\\\word-0123456789abcdef`

	whole, err := json.Marshal(map[string]string{"prompt": "use " + secret + " here"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(whole), escaped) {
		t.Fatalf("test input %s does not hold the escaped form %s", whole, escaped)
	}

	scan, published, emit, snapshot := newRedactEmitter(t, "")
	emit(Event{Kind: KindTool, Tool: "Agent", Text: string(whole)})
	snapshot()

	if strings.Contains(scan.Log, escaped) || !strings.Contains(scan.Log, "[redacted]") {
		t.Errorf("scan.Log leaks the JSON-escaped credential: %q", scan.Log)
	}
	for _, line := range *published {
		if strings.Contains(line, escaped) {
			t.Errorf("published line leaks the JSON-escaped credential: %q", line)
		}
	}
}

// TestScanEmitter_redactsAgentInputParsedByHarness runs a Claude stream through
// the harness parser, so it covers summariseInput. Before harness v0.1.22 that
// cut non-bash tool input to 300 bytes, leaving the leading part of a token
// that straddles the cut unredactable.
func TestScanEmitter_redactsAgentInputParsedByHarness(t *testing.T) {
	scan, published, emit, snapshot := newRedactEmitter(t, redactTestToken)
	// Place the token at byte 280 of the raw input JSON, across the old cut.
	prefix := `{"prompt":"`
	command := "curl -H 'Authorization: Bearer "
	prompt := strings.Repeat("x", 280-len(prefix)-len(command)) + command + redactTestToken + "' http://host.docker.internal:8081/api"
	input, err := json.Marshal(map[string]string{"prompt": prompt})
	if err != nil {
		t.Fatal(err)
	}
	line := `{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Agent","input":` + string(input) + `}]}}`

	ClaudeHarness{}.ParseStream(strings.NewReader(line), emit)
	snapshot()

	leak := redactTestToken[:16]
	if !strings.Contains(scan.Log, "[agent]") {
		t.Fatalf("the Agent tool event did not reach the log: %q", scan.Log)
	}
	if strings.Contains(scan.Log, leak) {
		t.Errorf("scan.Log leaks part of the scan token: %q", scan.Log)
	}
	for _, line := range *published {
		if strings.Contains(line, leak) {
			t.Errorf("published line leaks part of the scan token: %q", line)
		}
	}
}

// TestScanEmitter_redactsSubagentDescription covers Event.Agent, which harness
// v0.1.22 fills from a subagent's task description and FormatEvent prints as
// an "[agent:...]" prefix on every event that subagent produces.
func TestScanEmitter_redactsSubagentDescription(t *testing.T) {
	scan, published, emit, snapshot := newRedactEmitter(t, redactTestToken)
	stream := strings.Join([]string{
		`{"type":"system","subtype":"task_started","task_id":"a1","tool_use_id":"toolu_fg","description":"probe with ` + redactTestToken + `","task_type":"local_agent","is_backgrounded":false}`,
		`{"type":"assistant","parent_tool_use_id":"toolu_fg","message":{"content":[{"type":"tool_use","id":"toolu_ls","name":"Bash","input":{"command":"ls"}}]}}`,
	}, "\n")

	ClaudeHarness{}.ParseStream(strings.NewReader(stream), emit)
	snapshot()

	if !strings.Contains(scan.Log, "[agent:") {
		t.Fatalf("no subagent event reached the log: %q", scan.Log)
	}
	if strings.Contains(scan.Log, redactTestToken) || !strings.Contains(scan.Log, "[redacted]") {
		t.Errorf("scan.Log leaks the token in a subagent description: %q", scan.Log)
	}
	if len(*published) == 0 {
		t.Fatal("nothing was published")
	}
	for _, line := range *published {
		if strings.Contains(line, redactTestToken) {
			t.Errorf("published line leaks the token in a subagent description: %q", line)
		}
	}
}
