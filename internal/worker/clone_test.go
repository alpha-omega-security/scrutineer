package worker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/git-pkgs/clone"

	"scrutineer/internal/db"
)

func TestPrepareLocalSrc(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "pkg", "doc.go"), []byte("package pkg\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	workRoot := t.TempDir()
	if err := prepareLocalSrc(srcDir, workRoot, func(Event) {}); err != nil {
		t.Fatalf("prepareLocalSrc: %v", err)
	}
	for _, rel := range []string{"src/main.go", "src/pkg/doc.go"} {
		if _, err := os.Stat(filepath.Join(workRoot, rel)); err != nil {
			t.Errorf("expected %s under workRoot: %v", rel, err)
		}
	}
}

func TestPrepareLocalSrcRejectsNonDir(t *testing.T) {
	tmp := t.TempDir()
	file := filepath.Join(tmp, "f.txt")
	if err := os.WriteFile(file, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := prepareLocalSrc(file, t.TempDir(), func(Event) {}); err == nil {
		t.Fatal("expected error on non-directory source")
	}
}

func TestPrepareLocalSrcWithoutGitDir(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	workRoot := t.TempDir()
	if err := prepareLocalSrc(srcDir, workRoot, func(Event) {}); err != nil {
		t.Fatalf("dir with no .git should still be copied: %v", err)
	}
	if commit := gitHead(filepath.Join(workRoot, "src")); commit != "" {
		t.Errorf("gitHead on non-git dir = %q, want empty string (Scan.Commit will be blank)", commit)
	}
}

func TestPrepareLocalSrcFollowsSymlinkRoot(t *testing.T) {
	realDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(realDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}

	workRoot := t.TempDir()
	if err := prepareLocalSrc(link, workRoot, func(Event) {}); err != nil {
		t.Fatalf("prepareLocalSrc on symlink root: %v", err)
	}

	if _, err := os.Stat(filepath.Join(workRoot, "src", "main.go")); err != nil {
		t.Errorf("expected src/main.go after copying through symlink root: %v", err)
	}
}

func TestPrepareLocalSrcRejectsMissing(t *testing.T) {
	if err := prepareLocalSrc("/does/not/exist/scrutineer-test", t.TempDir(), func(Event) {}); err == nil {
		t.Fatal("expected error on missing source")
	}
}

// fetchRef checkout of a branch/tag/SHA/empty and parseRemoteHeads are
// tested upstream in github.com/git-pkgs/clone (ensure_test.go,
// remote_test.go); the equivalent scrutineer tests were removed when the
// implementation moved there.

func TestListRemoteBranchesRejectsNonHTTPS(t *testing.T) {
	for _, u := range []string{"file:///etc", "git@github.com:foo/bar", "http://x/y", ""} {
		if _, err := ListRemoteBranches(context.Background(), u); err == nil {
			t.Errorf("ListRemoteBranches(%q) should reject non-https", u)
		}
	}
}

func TestValidateGitURL(t *testing.T) {
	good := []string{
		"https://github.com/splitrb/split",
		"https://gitlab.com/foo/bar.git",
	}
	for _, u := range good {
		if err := validateGitURL(u); err != nil {
			t.Errorf("should allow %q: %v", u, err)
		}
	}

	bad := []string{
		"http://github.com/foo/bar",
		"git@github.com:foo/bar.git",
		"ssh://git@host/repo",
		"file:///etc/passwd",
		"--upload-pack=/bin/sh",
		"-c core.fsmonitor=evil",
		"ext::sh -c evil",
		"",
	}
	for _, u := range bad {
		if err := validateGitURL(u); err == nil {
			t.Errorf("should reject %q", u)
		}
	}
}

func TestValidateGitRef(t *testing.T) {
	good := []string{
		"",
		"main",
		"master",
		"release/1.0",
		"v1.2.3",
		"feature/abc_def-1",
		"users/alice/topic.branch",
	}
	for _, r := range good {
		if err := ValidateGitRef(r); err != nil {
			t.Errorf("should allow %q: %v", r, err)
		}
	}

	bad := []string{
		"-upload-pack=/bin/sh",
		"--all",
		"foo..bar",
		"../etc/passwd",
		"branch with space",
		"branch;rm -rf /",
		"branch\nmain",
		"head@{0}",
		"refs/heads/main^",
		"branch~1",
	}
	for _, r := range bad {
		if err := ValidateGitRef(r); err == nil {
			t.Errorf("should reject %q", r)
		}
	}
}

// TestCloneOrFetchRejectsBadRefBeforeNetwork pins the contract that a bad
// ref short-circuits cloneOrFetch before any git invocation runs. The dst
// has no .git directory, so without the validation gate the function would
// fall through to `git clone` and try to reach example.invalid.
func TestCloneOrFetchRejectsBadRefBeforeNetwork(t *testing.T) {
	dst := t.TempDir()
	err := cloneOrFetch(context.Background(), gitRetry{}, "https://example.invalid/repo", dst, false, "--upload-pack=/bin/sh", submoduleOptions{}, func(Event) {
		t.Errorf("emit must not be called when validation rejects the ref")
	})
	if err == nil {
		t.Fatal("expected error for bad ref")
	}
	if !strings.Contains(err.Error(), "invalid ref") {
		t.Errorf("error %q should mention invalid ref", err)
	}
}

// TestCloneOrFetchRejectsBadURL keeps the URL gate covered through the
// same entry point so a future refactor that re-orders the validators
// trips this test rather than silently changing the order users see.
func TestCloneOrFetchRejectsBadURL(t *testing.T) {
	err := cloneOrFetch(context.Background(), gitRetry{}, "ssh://git@example.invalid/repo", t.TempDir(), false, "main", submoduleOptions{}, func(Event) {})
	if err == nil {
		t.Fatal("expected error for non-https URL")
	}
	if !strings.Contains(err.Error(), "https://") {
		t.Errorf("error %q should mention https requirement", err)
	}
}

// newPrivateSubmoduleOrigin serves an origin whose vendor/private submodule
// points at submoduleURL, which is never reachable without credentials. It
// returns the origin's URL and directory.
func newPrivateSubmoduleOrigin(t *testing.T, submoduleURL string, extraConfig ...string) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	originDir := t.TempDir()
	testGit(t, originDir, "init", "--quiet", "-b", "main")
	testGit(t, originDir, "config", "-f", ".gitmodules", "submodule.private.path", "vendor/private")
	testGit(t, originDir, "config", "-f", ".gitmodules", "submodule.private.url", submoduleURL)
	testGit(t, originDir, "add", ".gitmodules")
	testGit(t, originDir, "update-index", "--add", "--cacheinfo",
		"160000,0123456789abcdef0123456789abcdef01234567,vendor/private")
	testGit(t, originDir, "commit", "--quiet", "-m", "private submodule")

	url := "https://clone.test/private-submodule"
	config := append([]string{
		"url.file://" + originDir + ".insteadOf", url,
		"protocol.file.allow", "always",
	}, extraConfig...)
	for i := 0; i < len(config); i += 2 {
		t.Setenv(fmt.Sprintf("GIT_CONFIG_KEY_%d", i/2), config[i])
		t.Setenv(fmt.Sprintf("GIT_CONFIG_VALUE_%d", i/2), config[i+1])
	}
	t.Setenv("GIT_CONFIG_COUNT", fmt.Sprint(len(config)/2))
	t.Setenv("GIT_ALLOW_PROTOCOL", "https:file")
	return url, originDir
}

func TestPrepareRepoSrcLogsMissingSubmodule(t *testing.T) {
	url, _ := newPrivateSubmoduleOrigin(t, "https://127.0.0.1:1/example/private.git")

	w := &Worker{DataDir: shortTempDir(t)}
	var events []string
	if _, err := w.prepareRepoSrcWithOptions(
		context.Background(), url, "", t.TempDir(), RepoSrcOptions{RecurseSubmodules: true},
		func(e Event) { events = append(events, FormatEvent(e)) },
	); err != nil {
		t.Fatalf("prepare with submodules: %v", err)
	}
	log := strings.Join(events, "\n")
	want := "submodule vendor/private not fetched: fetch failed (https://127.0.0.1:1/example/private.git)"
	if !strings.Contains(log, want) {
		t.Errorf("scan log missing %q:\n%s", want, log)
	}
	if strings.Contains(log, "best effort") {
		t.Errorf("scan log still marks the submodule step best effort:\n%s", log)
	}
}

func TestPrepareRepoSrcDoesNotCopyStaleSubmoduleCheckout(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	libraryDir := t.TempDir()
	testGit(t, libraryDir, "init", "--quiet", "-b", "main")
	if err := os.WriteFile(filepath.Join(libraryDir, "lib.c"), []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	testGit(t, libraryDir, "add", "lib.c")
	testGit(t, libraryDir, "commit", "--quiet", "-m", "old")

	const libraryURL = "https://clone.test/library"
	url, originDir := newPrivateSubmoduleOrigin(t, libraryURL, "url.file://"+libraryDir+".insteadOf", libraryURL)
	setGitlink := func(commit string) {
		testGit(t, originDir, "update-index", "--cacheinfo", "160000,"+commit+",vendor/private")
		testGit(t, originDir, "commit", "--quiet", "-m", "point submodule at "+commit)
	}
	setGitlink(testGit(t, libraryDir, "rev-parse", "HEAD"))

	w := &Worker{DataDir: shortTempDir(t)}
	options := RepoSrcOptions{RecurseSubmodules: true}
	first := t.TempDir()
	if _, err := w.prepareRepoSrcWithOptions(context.Background(), url, "", first, options, func(Event) {}); err != nil {
		t.Fatalf("first prepare: %v", err)
	}
	if _, err := os.Stat(filepath.Join(first, "src", "vendor", "private", "lib.c")); err != nil {
		t.Fatalf("submodule not checked out: %v", err)
	}

	setGitlink("0123456789abcdef0123456789abcdef01234567")
	second := t.TempDir()
	if _, err := w.prepareRepoSrcWithOptions(context.Background(), url, "", second, options, func(Event) {}); err != nil {
		t.Fatalf("second prepare: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(second, "src", "vendor", "private"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("scan copy holds the submodule's previous checkout: %d entries", len(entries))
	}
}

func TestPrepareRepoSrcUsesCredentialHelperOnlyForTrustedSubmodules(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)

	for _, test := range []struct {
		credentialURLs []string
		wantHelper     bool
	}{
		{nil, false},
		{[]string{server.URL + "/other"}, false},
		{[]string{server.URL + "/example"}, true},
	} {
		marker := filepath.Join(t.TempDir(), "helper-called")
		t.Setenv("SCRUTINEER_TEST_HELPER_MARKER", filepath.ToSlash(marker))
		url, _ := newPrivateSubmoduleOrigin(t, server.URL+"/example/private.git",
			"credential.helper", `!f() { echo "$1" >> "$SCRUTINEER_TEST_HELPER_MARKER"; }; f`,
			"http.sslVerify", "false",
		)

		w := &Worker{DataDir: shortTempDir(t), SubmoduleCredentialURLs: test.credentialURLs}
		var events []string
		if _, err := w.prepareRepoSrcWithOptions(
			context.Background(), url, "", t.TempDir(), RepoSrcOptions{RecurseSubmodules: true},
			func(e Event) { events = append(events, FormatEvent(e)) },
		); err != nil {
			t.Fatalf("credential URLs %q: prepare with submodules: %v", test.credentialURLs, err)
		}
		_, err := os.Stat(marker)
		if called := err == nil; called != test.wantHelper {
			t.Errorf("credential URLs %q: helper called = %v, want %v\n%s",
				test.credentialURLs, called, test.wantHelper, strings.Join(events, "\n"))
		}
		if !slices.ContainsFunc(events, func(e string) bool { return strings.Contains(e, "vendor/private not fetched") }) {
			t.Errorf("credential URLs %q: missing submodule not logged:\n%s", test.credentialURLs, strings.Join(events, "\n"))
		}
	}
}

func TestSubmoduleIssueText(t *testing.T) {
	for _, test := range []struct {
		issue clone.SubmoduleIssue
		want  string
	}{
		{
			clone.SubmoduleIssue{Path: "a", URL: "https://h/a.git", Reason: clone.SubmoduleIssueFetchFailed, Output: "fatal: denied"},
			"submodule a not fetched: fetch failed (https://h/a.git)\nfatal: denied",
		},
		{
			clone.SubmoduleIssue{Path: "a/b", Reason: clone.SubmoduleIssueDepthLimit},
			"submodule a/b not fetched: nested deeper than the submodule depth limit",
		},
		{
			clone.SubmoduleIssue{Path: "c", URL: "https://h/c.git", Reason: clone.SubmoduleIssueModuleLimit},
			"submodule c not fetched: over the submodule count limit (https://h/c.git)",
		},
	} {
		if got := submoduleIssueText(test.issue); got != test.want {
			t.Errorf("submoduleIssueText(%+v) = %q, want %q", test.issue, got, test.want)
		}
	}
}

// TestEnsureCloneWrapsValidationError confirms that ensureClone preserves
// the wrap-as-RepoUnreachableError pattern when the inner cloneOrFetch
// rejects bad input. The outer code branches on this error type to flip
// repositories into the unreachable state, so it must keep working
// regardless of which validator failed.
func TestEnsureCloneWrapsValidationError(t *testing.T) {
	_, err := ensureClone(context.Background(), db.Repository{URL: "https://example.invalid/repo"}, t.TempDir(), false, "--all", func(Event) {})
	if err == nil {
		t.Fatal("expected error for bad ref")
	}
	var ru *RepoUnreachableError
	if !errors.As(err, &ru) {
		t.Fatalf("error %T = %v, want *RepoUnreachableError wrapping the validation failure", err, err)
	}
	if !strings.Contains(ru.Error(), "invalid ref") {
		t.Errorf("RepoUnreachableError.Error() = %q, should mention invalid ref", ru.Error())
	}
}

// newRefOrigin serves originDir at a fake https URL through insteadOf.
// Pointing it at a path with no repository makes the remote unreachable.
func newRefOrigin(t *testing.T, originDir string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	url := "https://clone.test/ref-origin"
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "url.file://"+originDir+".insteadOf")
	t.Setenv("GIT_CONFIG_VALUE_0", url)
	t.Setenv("GIT_ALLOW_PROTOCOL", "https:file")
	return url
}

// TestEnsureCloneReportsMissingRefOnReachableRemote pins that a ref the
// remote does not have is a RefNotFoundError, not a RepoUnreachableError.
func TestEnsureCloneReportsMissingRefOnReachableRemote(t *testing.T) {
	originDir := t.TempDir()
	url := newRefOrigin(t, originDir)
	testGit(t, originDir, "init", "--quiet", "-b", "main")
	testGit(t, originDir, "commit", "--quiet", "--allow-empty", "-m", "init")
	testGit(t, originDir, "branch", "topic/release")

	for _, ref := range []string{"ffb6ecf7cc328b85d40f18dfd2faa641245a38bf", "no-such-branch", "release"} {
		t.Run(ref, func(t *testing.T) {
			_, err := ensureClone(context.Background(), db.Repository{URL: url}, t.TempDir(), false, ref, func(Event) {})
			if !errors.As(err, new(*RefNotFoundError)) {
				t.Fatalf("error %T = %v, want *RefNotFoundError", err, err)
			}
			if errors.As(err, new(*RepoUnreachableError)) {
				t.Errorf("error %v must not read as RepoUnreachableError", err)
			}
			if !strings.Contains(err.Error(), "ref "+ref+" not found") {
				t.Errorf("error %q should name the missing ref", err)
			}
		})
	}
}

func TestEnsureCloneReportsUnreachableRemoteWithRef(t *testing.T) {
	url := newRefOrigin(t, filepath.Join(t.TempDir(), "missing"))

	_, err := ensureClone(context.Background(), db.Repository{URL: url}, t.TempDir(), false, "main", func(Event) {})
	if !errors.As(err, new(*RepoUnreachableError)) {
		t.Fatalf("error %T = %v, want *RepoUnreachableError", err, err)
	}
	if errors.As(err, new(*RefNotFoundError)) {
		t.Errorf("error %v must not read as RefNotFoundError", err)
	}
}

// TestEnsureCloneReportsMissingRefOnEmptyRemote pins that a remote with no
// HEAD to advertise still reads as reachable when the ref is missing.
func TestEnsureCloneReportsMissingRefOnEmptyRemote(t *testing.T) {
	originDir := t.TempDir()
	url := newRefOrigin(t, originDir)
	testGit(t, originDir, "init", "--quiet", "-b", "main")

	_, err := ensureClone(context.Background(), db.Repository{URL: url}, t.TempDir(), false, "no-such-branch", func(Event) {})
	if !errors.As(err, new(*RefNotFoundError)) {
		t.Fatalf("error %T = %v, want *RefNotFoundError", err, err)
	}
}

// TestEnsureCloneDoesNotReportAdvertisedRefMissing pins that a local failure
// on a ref the remote advertises is not a RefNotFoundError.
func TestEnsureCloneDoesNotReportAdvertisedRefMissing(t *testing.T) {
	originDir := t.TempDir()
	url := newRefOrigin(t, originDir)
	testGit(t, originDir, "init", "--quiet", "-b", "main")
	testGit(t, originDir, "commit", "--quiet", "--allow-empty", "-m", "init")
	head := testGit(t, originDir, "rev-parse", "HEAD")

	for _, ref := range []string{"main", head} {
		t.Run(ref, func(t *testing.T) {
			work := t.TempDir()
			if _, err := ensureClone(context.Background(), db.Repository{URL: url}, work, false, ref, func(Event) {}); err != nil {
				t.Fatal(err)
			}
			// A lock left by a killed git fails the reset without involving the remote.
			if err := os.WriteFile(filepath.Join(work, "src", ".git", "index.lock"), nil, 0o644); err != nil {
				t.Fatal(err)
			}

			_, err := ensureClone(context.Background(), db.Repository{URL: url}, work, false, ref, func(Event) {})
			if err == nil {
				t.Fatal("ensureClone succeeded despite the stale index.lock")
			}
			if errors.As(err, new(*RefNotFoundError)) {
				t.Errorf("error %v must not read as RefNotFoundError", err)
			}
		})
	}
}

// TestRemoteLacksRefPinsURLOnRefusedTransport pins that the probe retries a
// refused insteadOf transport with the URL pinned, as the clone does, and
// judges the ref on what the pinned call advertises.
func TestRemoteLacksRefPinsURLOnRefusedTransport(t *testing.T) {
	url := "https://example.invalid/repo"
	run := func(_ context.Context, _ string, _ []string, args ...string) (string, error) {
		if !slices.Contains(args, "url."+url+".insteadOf="+url) {
			return "fatal: transport 'ssh' not allowed", errors.New("exit status 128")
		}
		return "0123456789abcdef0123456789abcdef01234567\trefs/heads/main\n", nil
	}

	if remoteLacksRef(context.Background(), gitRetry{run: run}, url, t.TempDir(), "main") {
		t.Error("remoteLacksRef(main) = true, want false for a ref the pinned call advertises")
	}
	if !remoteLacksRef(context.Background(), gitRetry{run: run}, url, t.TempDir(), "no-such-branch") {
		t.Error("remoteLacksRef(no-such-branch) = false, want true")
	}
}

// TestCloneOrFetchReportsCancellationDuringRefProbe pins that a scan cancelled
// while the missing-ref probe runs comes back as a cancellation, not as the
// fetch failure ensureClone would flag as an unreachable repository.
func TestCloneOrFetchReportsCancellationDuringRefProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run := func(ctx context.Context, _ string, _ []string, args ...string) (string, error) {
		if slices.Contains(args, "ls-remote") {
			cancel()
			return "", ctx.Err()
		}
		return "fatal: remote error: upload-pack: not our ref", errors.New("exit status 128")
	}

	err := cloneOrFetch(ctx, gitRetry{run: run}, "https://example.invalid/repo", filepath.Join(t.TempDir(), "src"),
		false, "ffb6ecf7cc328b85d40f18dfd2faa641245a38bf", submoduleOptions{}, func(Event) {})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error %v, want context.Canceled", err)
	}
}
