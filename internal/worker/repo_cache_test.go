package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/git-pkgs/clone"

	"scrutineer/internal/db"
	"scrutineer/internal/db/dbtest"
	"scrutineer/internal/testutil"
)

// seedCacheFile writes a file of n bytes into the clone cache for url under
// dataDir, so RepoDiskUsage reports a known non-zero size.
func seedCacheFile(t *testing.T, dataDir, url string, n int) {
	t.Helper()
	dir := RepoCacheRoot(dataDir, url)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "blob"), make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshRepoDiskUsage_storesComputedSize(t *testing.T) {
	dataDir := t.TempDir()
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/a", Name: "a"}
	gdb.Create(&repo)
	seedCacheFile(t, dataDir, repo.URL, 2048)

	w := &Worker{DB: gdb, DataDir: dataDir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w.refreshRepoDiskUsage(repo.ID, false)

	var got db.Repository
	gdb.First(&got, repo.ID)
	if got.DiskBytes != 2048 {
		t.Errorf("DiskBytes = %d, want 2048", got.DiskBytes)
	}
}

func TestBackfillRepoDiskUsage_fillsZeroRowsSkipsLocal(t *testing.T) {
	dataDir := t.TempDir()
	gdb := dbtest.Open(t)
	remote := db.Repository{URL: "https://example.com/remote", Name: "remote"}
	local := db.Repository{URL: "file:///tmp/local", Name: "local"}
	uncached := db.Repository{URL: "https://example.com/uncached", Name: "uncached"}
	gdb.Create(&remote)
	gdb.Create(&local)
	gdb.Create(&uncached)
	seedCacheFile(t, dataDir, remote.URL, 4096)
	// A local repo with a stray cache dir must still be skipped on IsLocal.
	seedCacheFile(t, dataDir, local.URL, 9999)

	BackfillRepoDiskUsage(gdb, dataDir)

	sizeOf := func(id uint) int64 {
		var r db.Repository
		gdb.First(&r, id)
		return r.DiskBytes
	}
	if got := sizeOf(remote.ID); got != 4096 {
		t.Errorf("remote DiskBytes = %d, want 4096", got)
	}
	if got := sizeOf(local.ID); got != 0 {
		t.Errorf("local DiskBytes = %d, want 0 (local repos skipped)", got)
	}
	if got := sizeOf(uncached.ID); got != 0 {
		t.Errorf("uncached DiskBytes = %d, want 0 (no cache dir)", got)
	}
}

func TestBackfillRepoDiskUsage_leavesNonZeroAlone(t *testing.T) {
	dataDir := t.TempDir()
	gdb := dbtest.Open(t)
	repo := db.Repository{URL: "https://example.com/keep", Name: "keep", DiskBytes: 123}
	gdb.Create(&repo)
	// Cache on disk says 4096, but the row already carries a value; the
	// backfill only touches rows at 0, so the stored value must be kept.
	seedCacheFile(t, dataDir, repo.URL, 4096)

	BackfillRepoDiskUsage(gdb, dataDir)

	var got db.Repository
	gdb.First(&got, repo.ID)
	if got.DiskBytes != 123 {
		t.Errorf("DiskBytes = %d, want 123 (non-zero rows are not re-walked)", got.DiskBytes)
	}
}

func TestRepoCacheRoot(t *testing.T) {
	a := RepoCacheRoot("/data", "https://github.com/a/b")
	b := RepoCacheRoot("/data", "https://github.com/a/b")
	c := RepoCacheRoot("/data", "https://github.com/c/d")
	if a != b {
		t.Errorf("same URL should produce same path: %q vs %q", a, b)
	}
	if a == c {
		t.Errorf("different URLs should produce different paths, both %q", a)
	}
	// Pin the sha256(url) layout so a clone.Cache release that changes Dir()
	// fails here rather than silently re-keying every existing cache dir on
	// disk (docs/skills.md documents this layout, and RemoveAll on the old
	// path would leave orphans).
	want := filepath.Join("/data", "repo-cache",
		"426415da6467c87a94a513112f24b70d4b6adf406b39e4b9e74ac984d9221813")
	if a != want {
		t.Errorf("path %q, want %q", a, want)
	}
}

func newEmbeddedNativeOrigin(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	submoduleDir := t.TempDir()
	testGit(t, submoduleDir, "init", "--quiet", "-b", "main")
	if err := os.WriteFile(filepath.Join(submoduleDir, "native.c"), []byte("int native(void) { return 1; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	testGit(t, submoduleDir, "add", "native.c")
	testGit(t, submoduleDir, "commit", "--quiet", "-m", "native source")

	originDir := t.TempDir()
	testGit(t, originDir, "init", "--quiet", "-b", "main")
	if err := os.WriteFile(filepath.Join(originDir, "host.py"), []byte("print('host')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	testGit(t, originDir, "add", "host.py")
	testGit(t, originDir, "commit", "--quiet", "-m", "host source")
	url := "https://clone.test/embedded-native"
	submoduleURL := "https://github.com/example/native.git"
	t.Setenv("GIT_CONFIG_COUNT", "3")
	t.Setenv("GIT_CONFIG_KEY_0", "url.file://"+originDir+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_0", url)
	t.Setenv("GIT_CONFIG_KEY_1", "url.file://"+submoduleDir+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_1", submoduleURL)
	t.Setenv("GIT_CONFIG_KEY_2", "protocol.file.allow")
	t.Setenv("GIT_CONFIG_VALUE_2", "always")
	t.Setenv("GIT_ALLOW_PROTOCOL", "https:file")
	testGit(t, originDir, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
		submoduleURL, "vendor/native")
	testGit(t, originDir, "commit", "--quiet", "-m", "native submodule")
	return url
}

// shortTempDir is t.TempDir without the test name in the path. Git for Windows
// refuses a submodule whose gitdir sits past 260 characters ("'$GIT_DIR' too
// big") whatever core.longpaths says, and the per-scan cache nests a
// 64-character hash under DataDir.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove %s: %v", dir, err)
		}
	})
	return dir
}

func TestPrepareRepoSrcWithOptionsKeepsSubmodulesOptIn(t *testing.T) {
	url := newEmbeddedNativeOrigin(t)

	w := &Worker{DataDir: shortTempDir(t)}
	withSubmodules := t.TempDir()
	// The submodule step is best effort, so its git output only reaches the
	// scan log; keep it for the failure message.
	var events []string
	if _, err := w.prepareRepoSrcWithOptions(
		context.Background(), url, "", withSubmodules, RepoSrcOptions{RecurseSubmodules: true}, func(e Event) { events = append(events, FormatEvent(e)) },
	); err != nil {
		t.Fatalf("prepare with submodules: %v", err)
	}
	nativePath := filepath.Join(withSubmodules, "src", "vendor", "native", "native.c")
	if _, err := os.Stat(nativePath); err != nil {
		t.Fatalf("submodule source missing: %v\n%s", err, strings.Join(events, "\n"))
	}

	withoutSubmodules := t.TempDir()
	if _, err := w.PrepareSrc(context.Background(), url, "", withoutSubmodules, func(Event) {}); err != nil {
		t.Fatalf("prepare without submodules: %v", err)
	}
	plainNativePath := filepath.Join(withoutSubmodules, "src", "vendor", "native", "native.c")
	if _, err := os.Stat(plainNativePath); !os.IsNotExist(err) {
		t.Fatalf("ordinary source preparation included submodule content: %v", err)
	}
}

func TestEmbeddedNativeBriefSeesPreparedSubmodule(t *testing.T) {
	_, err := exec.LookPath("brief")
	if err != nil {
		t.Skip("brief not installed")
	}
	url := newEmbeddedNativeOrigin(t)
	w := &Worker{DataDir: t.TempDir()}
	workRoot := t.TempDir()
	if _, err := w.prepareRepoSrcWithOptions(
		context.Background(), url, "", workRoot, RepoSrcOptions{RecurseSubmodules: true}, func(Event) {},
	); err != nil {
		t.Fatal(err)
	}
	if err := stageEmbeddedNativeComponents(context.Background(), workRoot, ""); err != nil {
		t.Fatal(err)
	}

	script, err := filepath.Abs("../../skills/embedded-native/scripts/scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(workRoot, "report.json")
	cmd := exec.Command("bash", script, filepath.Join(workRoot, "src"), reportPath)
	cmd.Dir = workRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("embedded-native scan: %v\n%s", err, out)
	}
	reportJSON, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := ValidateReportSchema(loadBundledSchema(t, "../../skills/embedded-native/schema.json"), string(reportJSON)); got != "" {
		t.Fatalf("schema: %s\n%s", got, reportJSON)
	}
	type briefReport struct {
		Languages []struct {
			Name string `json:"name"`
		} `json:"languages"`
		Tools map[string][]struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	var report struct {
		SchemaVersion int                       `json:"schema_version"`
		Root          briefReport               `json:"root"`
		Components    []embeddedNativeComponent `json:"components"`
		Submodules    []briefReport             `json:"submodules"`
	}
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		t.Fatalf("decode embedded-native report: %v\n%s", err, reportJSON)
	}
	if report.SchemaVersion != 1 || len(report.Submodules) != 1 {
		t.Fatalf("report version = %d, submodules = %d", report.SchemaVersion, len(report.Submodules))
	}
	if len(report.Components) != 1 {
		t.Fatalf("components = %+v, want one", report.Components)
	}
	component := report.Components[0]
	wantCommit := testGit(t, filepath.Join(workRoot, "src", "vendor", "native"), "rev-parse", "HEAD")
	if component.Path != "vendor/native" || component.URL != "https://github.com/example/native.git" ||
		component.Commit != wantCommit || component.PURL != "pkg:github/example/native@"+wantCommit ||
		!component.Initialized || component.Status != "initialized" || component.Error != "" {
		t.Errorf("component = %+v", component)
	}
	for name, languages := range map[string][]struct {
		Name string `json:"name"`
	}{"root": report.Root.Languages, "submodule": report.Submodules[0].Languages} {
		want := map[string]string{"root": "Python", "submodule": "C"}[name]
		found := false
		for _, language := range languages {
			if language.Name == want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s Brief languages = %v, missing %s", name, languages, want)
		}
	}
	var foundSubmodules bool
	for _, tool := range report.Root.Tools["dependency_bot"] {
		if tool.Name == "Git Submodules" {
			foundSubmodules = true
		}
	}
	if !foundSubmodules {
		t.Errorf("root Brief dependency_bot tools = %v, missing Git Submodules", report.Root.Tools["dependency_bot"])
	}
}

func TestEmbeddedNativeComponentInScope(t *testing.T) {
	for _, tt := range []struct {
		name          string
		componentPath string
		subPath       string
		want          bool
	}{
		{name: "root", componentPath: "vendor/native", want: true},
		{name: "inside scope", componentPath: "packages/app/vendor/native", subPath: "packages/app", want: true},
		{name: "contains scope", componentPath: "vendor/native", subPath: "vendor/native/src", want: true},
		{name: "sibling", componentPath: "packages/other/vendor/native", subPath: "packages/app", want: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := embeddedNativeComponentInScope(tt.componentPath, tt.subPath); got != tt.want {
				t.Errorf("embeddedNativeComponentInScope(%q, %q) = %t, want %t", tt.componentPath, tt.subPath, got, tt.want)
			}
		})
	}
}

func TestEmbeddedNativeBriefFailureWritesErrorReport(t *testing.T) {
	skipWithoutBash(t)
	root := t.TempDir()
	src := filepath.Join(root, "src")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBrief := filepath.Join(bin, "brief")
	if err := os.WriteFile(fakeBrief, []byte("#!/usr/bin/env bash\necho 'brief failed' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	script, err := filepath.Abs("../../skills/embedded-native/scripts/scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(root, "report.json")
	cmd := exec.Command("bash", script, src, reportPath)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("embedded-native scan: %v\n%s", err, out)
	}
	reportJSON, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := ValidateReportSchema(loadBundledSchema(t, "../../skills/embedded-native/schema.json"), string(reportJSON)); got != "" {
		t.Fatalf("schema: %s\n%s", got, reportJSON)
	}
	var report struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		t.Fatal(err)
	}
	if report.Error != "brief root scan failed" {
		t.Errorf("error = %q, want brief root scan failed", report.Error)
	}
	if !strings.Contains(string(out), "brief failed") {
		t.Errorf("stderr = %q, want Brief failure", out)
	}
}

func TestEnsureCommit_noCacheIsNoOp(t *testing.T) {
	w := &Worker{DataDir: t.TempDir()}
	if err := w.EnsureCommit(context.Background(), "https://example.com/x", "deadbeef"); err != nil {
		t.Errorf("EnsureCommit with no cache: %v", err)
	}
}

func TestEnsureCommit_reachableCommitIsNoOp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dataDir := t.TempDir()
	url := "https://example.com/repo"
	cacheSrc := filepath.Join(RepoCacheRoot(dataDir, url), "src")
	if err := os.MkdirAll(cacheSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", cacheSrc}, args...)...)
		cmd.Env = testutil.GitEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "--quiet", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(cacheSrc, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "f")
	run("commit", "--quiet", "-m", "first")
	head := run("rev-parse", "HEAD")

	w := &Worker{DataDir: dataDir}
	if err := w.EnsureCommit(context.Background(), url, head); err != nil {
		t.Errorf("EnsureCommit with reachable commit: %v", err)
	}
	if err := w.EnsureCommit(context.Background(), url, strings.ToUpper(head)); err != nil {
		t.Errorf("EnsureCommit with uppercase commit: %v", err)
	}
}

func TestEnsureCommit_unreachableNonShallowIsNoOp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dataDir := t.TempDir()
	url := "https://example.com/repo"
	cacheSrc := filepath.Join(RepoCacheRoot(dataDir, url), "src")
	if err := os.MkdirAll(cacheSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", cacheSrc, "init", "--quiet", "-b", "main")
	cmd.Env = testutil.GitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	w := &Worker{DataDir: dataDir}
	if err := w.EnsureCommit(context.Background(), url, "0000000000000000000000000000000000000000"); err != nil {
		t.Errorf("EnsureCommit on non-shallow without commit should be no-op: %v", err)
	}
}

func newHistoryOrigin(t *testing.T, commits int) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	originDir := t.TempDir()
	testGit(t, originDir, "init", "--quiet", "-b", "main")
	for i := range commits {
		name := "f" + strings.Repeat("x", i) + ".txt"
		if err := os.WriteFile(filepath.Join(originDir, name), []byte("data\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		testGit(t, originDir, "add", name)
		testGit(t, originDir, "commit", "--quiet", "-m", "commit "+name)
	}
	url := "https://clone.test/history"
	t.Setenv("GIT_CONFIG_COUNT", "2")
	t.Setenv("GIT_CONFIG_KEY_0", "url.file://"+originDir+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_0", url)
	t.Setenv("GIT_CONFIG_KEY_1", "protocol.file.allow")
	t.Setenv("GIT_CONFIG_VALUE_1", "always")
	t.Setenv("GIT_ALLOW_PROTOCOL", "https:file")
	return url
}

func commitCount(t *testing.T, dir string) int {
	t.Helper()
	out, err := exec.Command("git", "-C", dir, "rev-list", "--count", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPrepareRepoSrcFullHistoryUsesSeparateCache(t *testing.T) {
	url := newHistoryOrigin(t, 3)
	w := &Worker{DataDir: shortTempDir(t)}

	full := t.TempDir()
	if _, err := w.prepareRepoSrcWithOptions(
		context.Background(), url, "", full, RepoSrcOptions{FullHistory: true}, func(Event) {},
	); err != nil {
		t.Fatalf("full prepare: %v", err)
	}
	if n := commitCount(t, filepath.Join(full, "src")); n != 3 {
		t.Errorf("full-history src has %d commits, want 3", n)
	}
	if _, err := os.Stat(filepath.Join(RepoCacheRoot(w.DataDir, url), "full-history")); err != nil {
		t.Errorf("full-history cache dir missing: %v", err)
	}

	shallow := t.TempDir()
	if _, err := w.PrepareSrc(context.Background(), url, "", shallow, func(Event) {}); err != nil {
		t.Fatalf("shallow prepare: %v", err)
	}
	if n := commitCount(t, filepath.Join(shallow, "src")); n != 1 {
		t.Errorf("default cache src has %d commits, want 1", n)
	}
}

func TestRepoCacheDir(t *testing.T) {
	tests := []struct {
		options RepoSrcOptions
		want    string
	}{
		{RepoSrcOptions{}, "r"},
		{RepoSrcOptions{RecurseSubmodules: true}, filepath.Join("r", "with-submodules")},
		{RepoSrcOptions{FullHistory: true}, filepath.Join("r", "full-history")},
		{RepoSrcOptions{FullHistory: true, RecurseSubmodules: true}, filepath.Join("r", "full-history-with-submodules")},
	}
	for _, tt := range tests {
		if got := repoCacheDir("r", tt.options); got != tt.want {
			t.Errorf("repoCacheDir(%+v) = %q, want %q", tt.options, got, tt.want)
		}
	}
}

func TestPrepareSkillRepoSrcFallsBackToShallow(t *testing.T) {
	var calls []RepoSrcOptions
	var events []string
	w := &Worker{
		PrepareRepoSrcWithOptions: func(
			_ context.Context, _, _, _ string, options RepoSrcOptions, _ func(Event),
		) (string, error) {
			calls = append(calls, options)
			if options.FullHistory {
				return "", errors.New("unshallow failed")
			}
			return "abc", nil
		},
	}
	commit, err := w.prepareSkillRepoSrc(
		context.Background(), "u", "", t.TempDir(),
		RepoSrcOptions{FullHistory: true, RecurseSubmodules: true}, 0,
		func(e Event) { events = append(events, e.Text) },
	)
	if err != nil || commit != "abc" {
		t.Fatalf("commit %q err %v", commit, err)
	}
	if len(calls) != 2 || calls[1].FullHistory || !calls[1].RecurseSubmodules {
		t.Errorf("calls = %+v", calls)
	}
	if len(events) != 1 || !strings.Contains(events[0], "full history unavailable (unshallow failed)") {
		t.Errorf("events = %q", events)
	}

	calls = nil
	w.PrepareRepoSrcWithOptions = func(
		ctx context.Context, _, _, _ string, options RepoSrcOptions, _ func(Event),
	) (string, error) {
		calls = append(calls, options)
		return "", context.Canceled
	}
	if _, err := w.prepareSkillRepoSrc(
		context.Background(), "u", "", t.TempDir(), RepoSrcOptions{FullHistory: true}, 0, func(Event) {},
	); !errors.Is(err, context.Canceled) || len(calls) != 1 {
		t.Errorf("cancellation retried: err %v calls %d", err, len(calls))
	}

	calls = nil
	w.PrepareRepoSrcWithOptions = func(
		_ context.Context, url, ref, _ string, options RepoSrcOptions, _ func(Event),
	) (string, error) {
		calls = append(calls, options)
		return "", &clone.RefNotFoundError{URL: url, Ref: ref, Err: errors.New("exit status 128")}
	}
	if _, err := w.prepareSkillRepoSrc(
		context.Background(), "u", "gone", t.TempDir(), RepoSrcOptions{FullHistory: true}, 0, func(Event) {},
	); !errors.As(err, new(*clone.RefNotFoundError)) || len(calls) != 1 {
		t.Errorf("missing ref retried: err %v calls %d", err, len(calls))
	}
}

// capFakeWorker returns a Worker whose clone writes fullSize bytes for a full
// history request and shallowSize bytes otherwise, recording each call.
func capFakeWorker(calls *[]RepoSrcOptions, fullSize, shallowSize int) *Worker {
	return &Worker{
		PrepareRepoSrcWithOptions: func(
			_ context.Context, _, _, workRoot string, options RepoSrcOptions, _ func(Event),
		) (string, error) {
			*calls = append(*calls, options)
			dst := filepath.Join(workRoot, "src")
			if err := os.RemoveAll(dst); err != nil {
				return "", err
			}
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return "", err
			}
			size := shallowSize
			if options.FullHistory {
				size = fullSize
			}
			return "abc", os.WriteFile(filepath.Join(dst, "blob"), make([]byte, size), 0o600)
		},
	}
}

func TestPrepareSkillRepoSrcFallsBackWhenFullHistoryExceedsCap(t *testing.T) {
	var calls []RepoSrcOptions
	var events []string
	w := capFakeWorker(&calls, 2048, 16)
	workRoot := t.TempDir()
	commit, err := w.prepareSkillRepoSrc(
		context.Background(), "u", "", workRoot, RepoSrcOptions{FullHistory: true}, 1024,
		func(e Event) { events = append(events, e.Text) },
	)
	if err != nil || commit != "abc" {
		t.Fatalf("commit %q err %v", commit, err)
	}
	if len(calls) != 2 || !calls[0].FullHistory || calls[1].FullHistory {
		t.Errorf("calls = %+v", calls)
	}
	if len(events) != 1 || !strings.Contains(events[0], "full history unavailable") ||
		!strings.Contains(events[0], "hardening cap") {
		t.Errorf("events = %q", events)
	}
	if err := checkWorkspaceCap(workRoot, 1024); err != nil {
		t.Errorf("workspace still over cap: %v", err)
	}
}

func TestPrepareSkillRepoSrcKeepsFullHistoryUnderCap(t *testing.T) {
	var calls []RepoSrcOptions
	var events []string
	w := capFakeWorker(&calls, 2048, 16)
	_, err := w.prepareSkillRepoSrc(
		context.Background(), "u", "", t.TempDir(), RepoSrcOptions{FullHistory: true}, 1<<20,
		func(e Event) { events = append(events, e.Text) },
	)
	if err != nil || len(calls) != 1 || !calls[0].FullHistory || len(events) != 0 {
		t.Errorf("err %v calls %+v events %q", err, calls, events)
	}
}

func TestPrepareSkillRepoSrcIgnoresCapWithoutFullHistory(t *testing.T) {
	var calls []RepoSrcOptions
	w := capFakeWorker(&calls, 2048, 2048)
	_, err := w.prepareSkillRepoSrc(
		context.Background(), "u", "", t.TempDir(), RepoSrcOptions{}, 1, func(Event) {},
	)
	if err != nil || len(calls) != 1 {
		t.Errorf("err %v calls %+v", err, calls)
	}
}

func TestWorkspaceCapFor(t *testing.T) {
	split := HostSplitRunner{
		Container:  ContainerRunner{Hardened: true},
		HostSkills: []string{"history"},
	}
	tests := []struct {
		name   string
		runner SkillRunner
		skill  string
		want   int64
	}{
		{"nil runner", nil, "recon", 0},
		{"plain container", ContainerRunner{}, "recon", 0},
		{"hardened", ContainerRunner{Hardened: true}, "recon", HardenedWorkspaceCapBytes},
		{"runtime only", ContainerRunner{HardenedRuntimeOnly: true}, "recon", HardenedWorkspaceCapBytes},
		{"split host skill", split, "history", 0},
		{"split container skill", split, "recon", HardenedWorkspaceCapBytes},
	}
	for _, tt := range tests {
		w := &Worker{Runner: tt.runner}
		if got := w.workspaceCapFor(tt.skill); got != tt.want {
			t.Errorf("%s: workspaceCapFor(%q) = %d, want %d", tt.name, tt.skill, got, tt.want)
		}
	}
}

func TestRepoCheckoutDirPrefersDefaultThenAnyCachedCheckout(t *testing.T) {
	dataDir := t.TempDir()
	url := "https://example.com/checkout-dir"
	root := RepoCacheRoot(dataDir, url)
	defaultSrc := filepath.Join(root, "src")
	if got := RepoCheckoutDir(context.Background(), dataDir, url, "0000000"); got != defaultSrc {
		t.Fatalf("no cache: got %q, want the default %q", got, defaultSrc)
	}
	withGit := func(dir string) string {
		if err := os.MkdirAll(filepath.Join(dir, "src", ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, "src")
	}
	submodules := withGit(repoCacheDir(root, RepoSrcOptions{RecurseSubmodules: true}))
	if got := RepoCheckoutDir(context.Background(), dataDir, url, "0000000"); got != submodules {
		t.Fatalf("only submodule cache: got %q, want %q", got, submodules)
	}
	fullHistory := withGit(repoCacheDir(root, RepoSrcOptions{FullHistory: true, RecurseSubmodules: true}))
	if got := RepoCheckoutDir(context.Background(), dataDir, url, "0000000"); got != fullHistory {
		t.Fatalf("full-history cache present: got %q, want %q", got, fullHistory)
	}
	withGit(root)
	if got := RepoCheckoutDir(context.Background(), dataDir, url, "0000000"); got != defaultSrc {
		t.Fatalf("default cache present: got %q, want %q", got, defaultSrc)
	}
}

func TestCheckoutForCommitUnshallowsAnOptionCache(t *testing.T) {
	url := newHistoryOrigin(t, 3)
	w := &Worker{DataDir: shortTempDir(t)}
	if _, err := w.prepareRepoSrcWithOptions(
		context.Background(), url, "", t.TempDir(), RepoSrcOptions{RecurseSubmodules: true}, func(Event) {},
	); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	want := filepath.Join(repoCacheDir(RepoCacheRoot(w.DataDir, url), RepoSrcOptions{RecurseSubmodules: true}), "src")
	if n := commitCount(t, want); n != 1 {
		t.Fatalf("submodule cache has %d commits before CheckoutForCommit, want 1", n)
	}
	src, err := w.CheckoutForCommit(context.Background(), url, "0000000000000000000000000000000000000000")
	if err != nil {
		t.Fatalf("CheckoutForCommit: %v", err)
	}
	if src != want {
		t.Fatalf("checkout dir %q, want the submodule cache %q", src, want)
	}
	if n := commitCount(t, src); n != 3 {
		t.Errorf("submodule cache has %d commits after CheckoutForCommit, want 3", n)
	}
}

func TestEnsureCommitInPinsURLAfterTransportRefusal(t *testing.T) {
	url := newHistoryOrigin(t, 2)
	w := &Worker{DataDir: shortTempDir(t)}
	if _, err := w.prepareRepoSrcWithOptions(
		context.Background(), url, "", t.TempDir(), RepoSrcOptions{RecurseSubmodules: true}, func(Event) {},
	); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	src := RepoCheckoutDir(context.Background(), w.DataDir, url, "0000000")
	var calls [][]string
	retry := clone.Retry{Attempts: 1, Run: func(ctx context.Context, dir string, env []string, args ...string) (string, error) {
		calls = append(calls, args)
		if len(calls) == 1 {
			return "fatal: transport 'file' not allowed", errors.New("exit status 128")
		}
		return "", nil
	}}
	if err := ensureCommitIn(context.Background(), retry, url, src, "0000000000000000000000000000000000000000"); err != nil {
		t.Fatalf("ensureCommitIn: %v", err)
	}
	if len(calls) != 2 || strings.Join(calls[1][:2], " ") != "-c url."+url+".insteadOf="+url {
		t.Fatalf("fetch not retried with the pinned URL: %q", calls)
	}
}

func TestEnsureCommitInAllowsOnlyHTTPSByDefault(t *testing.T) {
	url := newHistoryOrigin(t, 2)
	w := &Worker{DataDir: shortTempDir(t)}
	if _, err := w.prepareRepoSrcWithOptions(
		context.Background(), url, "", t.TempDir(), RepoSrcOptions{RecurseSubmodules: true}, func(Event) {},
	); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	src := RepoCheckoutDir(context.Background(), w.DataDir, url, "0000000")
	t.Setenv("GIT_ALLOW_PROTOCOL", "")
	var env []string
	retry := clone.Retry{Attempts: 1, Run: func(ctx context.Context, dir string, e []string, args ...string) (string, error) {
		env = e
		return "", nil
	}}
	if err := ensureCommitIn(context.Background(), retry, url, src, "0000000000000000000000000000000000000000"); err != nil {
		t.Fatalf("ensureCommitIn: %v", err)
	}
	if !slices.Contains(env, "GIT_ALLOW_PROTOCOL=https") {
		t.Fatalf("fetch env does not restrict protocols: %q", env)
	}
}

func TestRepoCheckoutDirPicksTheCacheThatHasTheCommit(t *testing.T) {
	url := newHistoryOrigin(t, 3)
	w := &Worker{DataDir: shortTempDir(t)}
	for _, options := range []RepoSrcOptions{{}, {FullHistory: true}} {
		if _, err := w.prepareRepoSrcWithOptions(context.Background(), url, "", t.TempDir(), options, func(Event) {}); err != nil {
			t.Fatalf("prepare %+v: %v", options, err)
		}
	}
	root := RepoCacheRoot(w.DataDir, url)
	defaultSrc := filepath.Join(root, "src")
	fullSrc := filepath.Join(repoCacheDir(root, RepoSrcOptions{FullHistory: true}), "src")
	head := strings.TrimSpace(testGit(t, defaultSrc, "rev-parse", "HEAD"))
	first := strings.TrimSpace(testGit(t, fullSrc, "rev-list", "--max-parents=0", "HEAD"))
	if got := RepoCheckoutDir(context.Background(), w.DataDir, url, head); got != defaultSrc {
		t.Errorf("HEAD commit: got %q, want the default cache %q", got, defaultSrc)
	}
	if got := RepoCheckoutDir(context.Background(), w.DataDir, url, first); got != fullSrc {
		t.Errorf("commit only in full history: got %q, want %q", got, fullSrc)
	}
}
