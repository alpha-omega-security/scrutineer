package worker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scrutineer/internal/db"
)

// These test-only shims keep the pre-extraction argv assertions below working
// as integration tests over SkillJob.toJob() + the module's Args()/Prompt().
// They exist so a harness-module bump that changes argv shape or prompt bytes
// fails an existing test rather than silently changing what operators see.
//
//nolint:unparam // maxTurns is always 0 in these tests; kept for signature parity
func buildClaudeArgs(sj SkillJob, effort string, maxTurns int) []string {
	return ClaudeHarness{}.Args(sj.toJob(effort, maxTurns, ""))
}

func buildSkillPrompt(name, outputFile string) string {
	return ClaudeHarness{}.Prompt(SkillJob{Name: name, OutputFile: outputFile}.toJob("", 0, ""))
}

func buildResumePrompt(name, outputFile string) string {
	sj := SkillJob{Name: name, OutputFile: outputFile, ResumeSessionID: "x"}
	return ClaudeHarness{}.Prompt(sj.toJob("", 0, ""))
}

func claudeAccountErrorText(s string) string { return ClaudeHarness{}.AccountErrorText(s) }

func TestBuildLoggedPrompt_includesActivationAndRenderedSkill(t *testing.T) {
	skill := &db.Skill{
		Name:        "metadata",
		Description: "Identify the repository.",
		Body:        "## Workspace\n\n- `./src` — the cloned repo.",
		OutputFile:  "report.json",
	}
	got := buildLoggedPrompt(skill, "claude")
	for _, want := range []string{
		buildSkillPrompt("metadata", "report.json"),
		"--- SKILL.md ---",
		"name: metadata",
		"description: Identify the repository.",
		"## Workspace",
		"./src",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("logged prompt missing %q\nfull prompt:\n%s", want, got)
		}
	}
}

func TestBuildLoggedPrompt_usesBackendActivationPrompt(t *testing.T) {
	skill := &db.Skill{
		Name:        "metadata",
		Description: "Identify the repository.",
		OutputFile:  "report.json",
	}
	for _, tc := range []struct {
		backend string
		prefix  string
	}{
		{"codex", "Follow the instructions in ./skills/metadata/SKILL.md"},
		{"opencode", "Follow the instructions in ./.opencode/skill/metadata/SKILL.md"},
	} {
		t.Run(tc.backend, func(t *testing.T) {
			got := buildLoggedPrompt(skill, tc.backend)
			if !strings.HasPrefix(got, tc.prefix) {
				t.Errorf("logged prompt = %q, want prefix %q", got, tc.prefix)
			}
			if strings.HasPrefix(got, `Use the "metadata" skill`) {
				t.Errorf("logged prompt uses claude activation wording: %q", got)
			}
		})
	}
}

func TestLocalClaude_RunSkill_rejectsProfileRequiringSkill(t *testing.T) {
	work := t.TempDir()
	sj := SkillJob{
		Name:            "php-only",
		WorkRoot:        work,
		SrcReady:        true,
		RequiresProfile: "php",
	}
	_, err := LocalClaude{}.RunSkill(context.Background(), sj, func(Event) {})
	if err == nil {
		t.Fatal("expected requires_profile to be rejected by local runner")
	}
	if !strings.Contains(err.Error(), "php") || !strings.Contains(err.Error(), "local runner") {
		t.Errorf("error %q should mention php and local runner", err)
	}
}

func TestBuildClaudeArgs_NoAllowedTools(t *testing.T) {
	sj := SkillJob{Name: "metadata", Model: "claude-opus-4-8", OutputFile: "report.json"}
	args := buildClaudeArgs(sj, "", 0)

	if got := flagValue(args, "--permission-mode"); got != "bypassPermissions" {
		t.Errorf("permission-mode = %q, want bypassPermissions", got)
	}
	if slices.Contains(args, "--allowedTools") {
		t.Errorf("did not expect --allowedTools in %v", args)
	}
	if got := flagValue(args, "--max-turns"); got != "30" {
		t.Errorf("max-turns = %q, want default 30", got)
	}
	if args[len(args)-1] != buildSkillPrompt("metadata", "report.json") {
		t.Errorf("prompt is not the final arg: %v", args)
	}
}

func TestBuildClaudeArgs_AllowedTools(t *testing.T) {
	sj := SkillJob{
		Name:         "metadata",
		Model:        "claude-sonnet-5",
		OutputFile:   "report.json",
		AllowedTools: "Read,Write,WebFetch",
		MaxTurns:     50,
	}
	args := buildClaudeArgs(sj, "high", 0)

	if got := flagValue(args, "--permission-mode"); got != "acceptEdits" {
		t.Errorf("permission-mode = %q, want acceptEdits", got)
	}
	if got := flagValue(args, "--allowedTools"); got != "Read,Write,WebFetch,Skill" {
		t.Errorf("allowedTools = %q, want Read,Write,WebFetch,Skill", got)
	}
	if got := flagValue(args, "--model"); got != "claude-sonnet-5" {
		t.Errorf("model = %q", got)
	}
	if got := flagValue(args, "--effort"); got != "high" {
		t.Errorf("effort = %q, want high", got)
	}
	if got := flagValue(args, "--max-turns"); got != "50" {
		t.Errorf("max-turns = %q, want per-skill 50", got)
	}
}

func TestBuildClaudeArgs_EffortPerScanWins(t *testing.T) {
	sj := SkillJob{Name: "security-deep-dive", Model: "claude-opus-4-8", OutputFile: "report.json", Effort: "max"}
	args := buildClaudeArgs(sj, "high", 0)
	if got := flagValue(args, "--effort"); got != "max" {
		t.Errorf("effort = %q, want per-scan max over runner high", got)
	}
}

func TestBuildClaudeArgs_EffortFallsBackToRunner(t *testing.T) {
	sj := SkillJob{Name: "metadata", Model: "claude-opus-4-8", OutputFile: "report.json"}
	args := buildClaudeArgs(sj, "high", 0)
	if got := flagValue(args, "--effort"); got != "high" {
		t.Errorf("effort = %q, want runner default high", got)
	}
}

func TestBuildClaudeArgs_NoEffortWhenUnset(t *testing.T) {
	sj := SkillJob{Name: "metadata", Model: "claude-opus-4-8", OutputFile: "report.json"}
	args := buildClaudeArgs(sj, "", 0)
	if slices.Contains(args, "--effort") {
		t.Errorf("did not expect --effort in %v", args)
	}
}

func TestEffectiveEffort(t *testing.T) {
	if got := effectiveEffort("max", "high"); got != "max" {
		t.Errorf("per-scan should win: got %q", got)
	}
	if got := effectiveEffort("", "high"); got != "high" {
		t.Errorf("empty per-scan falls back to runner: got %q", got)
	}
	if got := effectiveEffort("", ""); got != "" {
		t.Errorf("both empty stays empty: got %q", got)
	}
}

func TestBuildClaudeArgs_Resume(t *testing.T) {
	sj := SkillJob{
		Name:            "security-deep-dive",
		Model:           "claude-opus-4-8",
		OutputFile:      "report.json",
		ResumeSessionID: "abc-123",
	}
	args := buildClaudeArgs(sj, "", 0)

	if got := flagValue(args, "--resume"); got != "abc-123" {
		t.Errorf("--resume = %q, want abc-123", got)
	}
	// A resumed run carries on the prior conversation, so it must not
	// re-send the original activation prompt.
	last := args[len(args)-1]
	if last == buildSkillPrompt(sj.Name, sj.OutputFile) {
		t.Errorf("resume should not reuse the activation prompt, got %q", last)
	}
	if last != buildResumePrompt(sj.Name, sj.OutputFile) {
		t.Errorf("final arg = %q, want the resume prompt", last)
	}
	// The deliverable still has to be restated so a resumed agent writes it.
	if !strings.Contains(last, "report.json") {
		t.Errorf("resume prompt %q should restate the output file", last)
	}
	if !strings.Contains(last, "validate-report") {
		t.Errorf("resume prompt %q should restate schema validation", last)
	}
}

func TestBuildClaudeArgs_CustomResumePrompt(t *testing.T) {
	sj := SkillJob{
		Name:            "metadata",
		Model:           "claude-opus-4-8",
		OutputFile:      "report.json",
		ResumeSessionID: "abc-123",
		ResumePrompt:    "repair the schema mismatch",
	}
	args := buildClaudeArgs(sj, "", 0)

	if got := args[len(args)-1]; got != sj.ResumePrompt {
		t.Errorf("final arg = %q, want custom resume prompt", got)
	}
}

func TestBuildClaudeArgs_FreshPromptOverride(t *testing.T) {
	sj := SkillJob{
		Name:   "chat",
		Model:  "claude-opus-4-8",
		Prompt: "Analyst: how does auth work?",
	}
	args := buildClaudeArgs(sj, "", 0)

	if got := args[len(args)-1]; got != sj.Prompt {
		t.Errorf("final arg = %q, want the fresh-run Prompt override", got)
	}
}

func TestBuildClaudeArgs_ResumeIgnoresFreshPrompt(t *testing.T) {
	sj := SkillJob{
		Name:            "chat",
		Model:           "claude-opus-4-8",
		ResumeSessionID: "abc-123",
		ResumePrompt:    "follow up",
		Prompt:          "should be ignored on resume",
	}
	args := buildClaudeArgs(sj, "", 0)

	if got := args[len(args)-1]; got != sj.ResumePrompt {
		t.Errorf("final arg = %q, want ResumePrompt to win on a resume", got)
	}
}

// acceptEdits auto-approves file writes, which is how a skill's report.json
// lands without a prompt. A job with no output file has nothing to write, so it
// must not get that mode: otherwise a read-only allow-list (a chat turn's
// Read,Grep,Glob) still lets the agent edit the clone.
func TestBuildClaudeArgs_PermissionModeFollowsOutputFile(t *testing.T) {
	mode := func(args []string) string {
		for i, a := range args {
			if a == "--permission-mode" && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}

	readOnly := buildClaudeArgs(SkillJob{Name: "chat", Model: "m", AllowedTools: "Read,Grep,Glob"}, "", 0)
	if got := mode(readOnly); got != "default" {
		t.Errorf("read-only job permission mode = %q, want %q", got, "default")
	}

	writer := buildClaudeArgs(SkillJob{Name: "recon", Model: "m", AllowedTools: "Read,Write,Grep,Glob", OutputFile: "report.json"}, "", 0)
	if got := mode(writer); got != "acceptEdits" {
		t.Errorf("report-writing skill permission mode = %q, want %q", got, "acceptEdits")
	}

	unrestricted := buildClaudeArgs(SkillJob{Name: "triage", Model: "m", OutputFile: "report.json"}, "", 0)
	if got := mode(unrestricted); got != "bypassPermissions" {
		t.Errorf("skill with no allow-list = %q, want %q", got, "bypassPermissions")
	}
}

func TestBuildClaudeArgs_NoResumeWhenUnset(t *testing.T) {
	sj := SkillJob{Name: "metadata", Model: "claude-opus-4-8", OutputFile: "report.json"}
	args := buildClaudeArgs(sj, "", 0)
	if slices.Contains(args, "--resume") {
		t.Errorf("did not expect --resume in %v", args)
	}
}

// TestLocalClaude_ResumeFallsBackToFresh drives RunSkill against a fake
// claude that fails any --resume (as the real binary does when the session
// is gone: an error line, no init event, exit 1) but succeeds on a fresh
// run. The runner must detect the missing init and restart without --resume
// so a lost session doesn't permanently wedge the retry lineage.
func TestLocalClaude_ResumeFallsBackToFresh(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$a\" = \"--resume\" ]; then\n" +
		"    echo 'No conversation found with session ID: x'\n" +
		"    echo '{\"type\":\"result\",\"subtype\":\"error_during_execution\",\"is_error\":true,\"session_id\":\"throwaway\",\"num_turns\":0}'\n" +
		"    exit 1\n" +
		"  fi\n" +
		"done\n" +
		"echo '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"fresh-sess\"}'\n" +
		"echo '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"ok\",\"num_turns\":1}'\n" +
		"printf '{\"done\":true}' > report.json\n" +
		"exit 0\n"
	writeFakeBin(t, bin, "claude", script)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	sj := SkillJob{
		Name:            "deep",
		Model:           "m",
		WorkRoot:        work,
		SrcReady:        true,
		OutputFile:      "report.json",
		ResumeSessionID: "dead-session",
	}
	var sawFallback bool
	res, err := LocalClaude{}.RunSkill(context.Background(), sj, func(e Event) {
		if e.Kind == KindText && strings.Contains(e.Text, "restarting fresh") {
			sawFallback = true
		}
	})
	if err != nil {
		t.Fatalf("RunSkill: %v", err)
	}
	if !sawFallback {
		t.Error("expected a resume-fallback log line")
	}
	if res.SessionID != "fresh-sess" {
		t.Errorf("SessionID = %q, want the fresh run's id", res.SessionID)
	}
	if res.Report != `{"done":true}` {
		t.Errorf("Report = %q, want the fresh run's output", res.Report)
	}
}

// A caller that supplies both a resume prompt and fresh framing (the chat
// runner) gets the fresh restart: without it a conversation whose harness
// session is gone would fail identically on every later turn, forever.
func TestLocalClaude_ResumePromptWithFreshPromptRestarts(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$a\" = \"--resume\" ]; then\n" +
		"    echo 'No conversation found with session ID: x'\n" +
		"    exit 1\n" +
		"  fi\n" +
		"done\n" +
		"echo \"$@\" >> argv.txt\n" +
		"echo '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"fresh-sess\"}'\n" +
		"echo '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"ok\",\"num_turns\":1}'\n" +
		"exit 0\n"
	writeFakeBin(t, bin, "claude", script)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	sj := SkillJob{
		Name:            "chat",
		Model:           "m",
		WorkRoot:        work,
		SrcReady:        true,
		ResumeSessionID: "dead-session",
		ResumePrompt:    "and the second one?",
		Prompt:          "Conversation framing. Analyst: and the second one?",
	}
	res, err := LocalClaude{}.RunSkill(context.Background(), sj, func(Event) {})
	if err != nil {
		t.Fatalf("RunSkill: %v", err)
	}
	if res.SessionID != "fresh-sess" {
		t.Errorf("SessionID = %q, want the fresh run's id", res.SessionID)
	}
	argv, err := os.ReadFile(filepath.Join(work, "argv.txt"))
	if err != nil {
		t.Fatalf("fresh run never happened: %v", err)
	}
	if !strings.Contains(string(argv), "Conversation framing") {
		t.Errorf("fresh run did not use Prompt: %s", argv)
	}
}

func TestLocalClaude_ResumePromptDoesNotFallbackToFresh(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$a\" = \"--resume\" ]; then\n" +
		"    echo 'No conversation found with session ID: x'\n" +
		"    echo '{\"type\":\"result\",\"subtype\":\"error_during_execution\",\"is_error\":true,\"num_turns\":0}'\n" +
		"    exit 1\n" +
		"  fi\n" +
		"done\n" +
		"printf '{\"fresh\":true}' > report.json\n" +
		"echo '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"fresh-sess\"}'\n" +
		"echo '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"ok\",\"num_turns\":1}'\n" +
		"exit 0\n"
	writeFakeBin(t, bin, "claude", script)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	sj := SkillJob{
		Name:            "deep",
		Model:           "m",
		WorkRoot:        work,
		SrcReady:        true,
		OutputFile:      "report.json",
		ResumeSessionID: "dead-session",
		ResumePrompt:    "repair report.json",
	}
	var sawNoFreshLog bool
	res, err := LocalClaude{}.RunSkill(context.Background(), sj, func(e Event) {
		if e.Kind == KindText && strings.Contains(e.Text, "not restarting a resume prompt fresh") {
			sawNoFreshLog = true
		}
	})
	if err == nil {
		t.Fatal("RunSkill succeeded, want resume failure without fresh fallback")
	}
	if !sawNoFreshLog {
		t.Error("expected log explaining repair resume was not restarted fresh")
	}
	if res.SessionID != "" {
		t.Errorf("SessionID = %q, want empty", res.SessionID)
	}
	if res.Report != "" {
		t.Errorf("Report = %q, want empty because fresh fallback must not run", res.Report)
	}
	if _, err := os.Stat(filepath.Join(work, "report.json")); !os.IsNotExist(err) {
		t.Fatalf("fresh fallback wrote report.json; stat err = %v", err)
	}
}

func TestAccountErrorText(t *testing.T) {
	for _, text := range []string{
		// usage / rate / quota limits
		"Claude usage limit reached. Your limit will reset later.",
		"API Error: 429 Too Many Requests",
		"quota exceeded for this account",
		// access disabled or revoked (the message a suspended account returns)
		"Your organization has disabled Claude subscription access for Claude Code · Use an Anthropic API key instead, or ask your admin to enable access",
	} {
		if got := claudeAccountErrorText(text); got == "" {
			t.Errorf("claudeAccountErrorText(%q) did not match", text)
		}
	}
	if got := claudeAccountErrorText("syntax error in generated report"); got != "" {
		t.Errorf("claudeAccountErrorText returned false positive %q", got)
	}
}

func flagValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestLocalClaude_RunSkill_rejectsScanEgressPolicy(t *testing.T) {
	sj := SkillJob{Name: "plain", WorkRoot: t.TempDir(), SrcReady: true, EgressPolicy: "net"}
	_, err := LocalClaude{}.RunSkill(context.Background(), sj, func(Event) { t.Error("local runner did work before refusing") })
	if err == nil || !strings.Contains(err.Error(), `"net"`) || !strings.Contains(err.Error(), "local runner") {
		t.Fatalf("err = %v, want a refusal naming the policy and the local runner", err)
	}
}

// The local runner clears a previous invocation's output before it starts. A
// resume that restored the partial report must keep it, or the resumed agent
// finds it gone again, while a run without one still starts clean.
func TestLocalClaude_KeepsRestoredReportOnResume(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\n" +
		"echo '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"sess-1\"}'\n" +
		"echo '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"ok\",\"num_turns\":1}'\n" +
		"exit 0\n"
	writeFakeBin(t, bin, "claude", script)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	const restored = `{"findings":[{"title":"partial"}]}`
	for _, tc := range []struct {
		name     string
		restored string
		want     string
	}{
		{"restored report kept", restored, restored},
		{"stale output cleared", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(work, "report.json"), []byte(restored), 0o600); err != nil {
				t.Fatal(err)
			}
			sj := SkillJob{
				Name: "deep", Model: "m", WorkRoot: work, SrcReady: true, OutputFile: "report.json",
				ResumeSessionID: "sess-1", restoredReport: tc.restored,
			}
			res, err := LocalClaude{}.RunSkill(context.Background(), sj, func(Event) {})
			if err != nil {
				t.Fatalf("RunSkill: %v", err)
			}
			if res.Report != tc.want {
				t.Errorf("Report = %q, want %q", res.Report, tc.want)
			}
		})
	}
}

// TestAccountErrorSource_ignoresToolInput keeps agent-authored tool input,
// such as a subagent prompt quoting a limit message, from pausing the account.
func TestAccountErrorSource_ignoresToolInput(t *testing.T) {
	const limit = "Claude usage limit reached. Your limit will reset later."
	if got := claudeAccountErrorText(accountErrorSource(Event{Kind: KindTool, Tool: "Agent", Text: limit})); got != "" {
		t.Errorf("tool input classified as an account error: %q", got)
	}
	if got := claudeAccountErrorText(accountErrorSource(Event{Kind: KindError, Text: limit})); got == "" {
		t.Error("an error event with a limit message was not classified")
	}

	var state containerRunErrorState
	state.observe(Event{Kind: KindTool, Tool: "Agent", Text: limit}, ClaudeHarness{}, "")
	if state.accountText != "" {
		t.Errorf("container observe classified tool input: %q", state.accountText)
	}
	state.observe(Event{Kind: KindError, Text: limit}, ClaudeHarness{}, "")
	if state.accountText == "" {
		t.Error("container observe missed an error event with a limit message")
	}
}
