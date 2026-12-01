package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/git-pkgs/clone"

	"scrutineer/internal/db"
)

const dirPerm = 0o755

// The add-repo branch picker's share of the remote-git retry policy. It is
// smaller than a scan's because it sits in front of a person: worst case one
// extra ls-remote and a fifth of a second, well inside the caller's request
// deadline.
const (
	branchPickerAttempts = 2
	branchPickerDelay    = 200 * time.Millisecond
)

// gitWaitDelay bounds how long a git invocation may sit in Wait after the
// process has exited or been cancelled while a transport grandchild still
// holds its output pipe. A package var so a test can shrink it; large enough
// in production never to clip a healthy command's final flush.
var gitWaitDelay = clone.DefaultWaitDelay

// RepoUnreachableError is returned when git clone/fetch fails because the
// remote is unreachable (deleted, private, wrong URL, network error).
type RepoUnreachableError = clone.UnreachableError

// RefNotFoundError is returned when fetching a ref fails and the remote
// answers without advertising it, typically a commit that was never pushed
// or was rewritten.
// It says nothing about the repository, so it is not a RepoUnreachableError.
type RefNotFoundError struct {
	URL string
	Ref string
	Err error
}

func (e *RefNotFoundError) Error() string {
	return fmt.Sprintf("ref %s not found on %s: %s", e.Ref, clone.RedactURL(e.URL), e.Err)
}

func (e *RefNotFoundError) Unwrap() error { return e.Err }

// prepareLocalSrc populates workRoot/src by copying the user's local
// directory. Mirrors prepareDependentSrc's "copy into per-scan src"
// pattern so the container mount can write into /work without touching the
// user's source tree. Validates that the path exists and is a directory
// before touching anything.
func prepareLocalSrc(localPath, workRoot string, emit func(Event)) error {
	info, err := os.Stat(localPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", localPath, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", localPath)
	}
	// filepath.Walk lstats the root, so a symlink-to-dir would be recreated
	// as a single dangling link inside ./src instead of its contents.
	resolved, err := filepath.EvalSymlinks(localPath)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", localPath, err)
	}
	dst := filepath.Join(workRoot, "src")
	if err := os.MkdirAll(workRoot, dirPerm); err != nil {
		return err
	}
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: "$ cp -r " + localPath + " ./src"})
	return CopyTree(resolved, dst)
}

// ensureClone returns the path to an up-to-date clone of repo.URL under
// the given work root. fullClone selects between --depth 1 (false, the
// default) and full history (true). Clones on first call; fetches +
// resets on subsequent ones. Each scan supplies its own work root
// (scan-{id}) so concurrent scans do not share src or report.json,
// removing a class of races where skill A's output gets clobbered by
// skill B removing report.json before A finishes reading it.
func ensureClone(ctx context.Context, repo db.Repository, work string, fullClone bool, ref string, emit func(Event)) (string, error) {
	return ensureCloneWithOptions(ctx, repo, work, fullClone, ref, submoduleOptions{}, emit)
}

// submoduleOptions selects whether a clone fetches submodules and which
// submodule URLs may use the host's credential helper.
type submoduleOptions struct {
	recurse        bool
	credentialURLs []string
}

func ensureCloneWithOptions(
	ctx context.Context,
	repo db.Repository,
	work string,
	fullClone bool,
	ref string,
	submodules submoduleOptions,
	emit func(Event),
) (string, error) {
	src := filepath.Join(work, "src")
	if err := os.MkdirAll(work, dirPerm); err != nil {
		return "", err
	}
	if err := cloneOrFetch(
		ctx, gitRetry{}, repo.URL, src, fullClone, ref, submodules, emit,
	); err != nil {
		// A cancelled or timed-out scan, like a missing ref, is not evidence
		// about the repository: flagging it unreachable would record a
		// spurious clone_error and hand the caller a fake "repository
		// unreachable" report. Propagate it instead so the worker treats it
		// as what it is.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			errors.As(err, new(*RefNotFoundError)) {
			return "", err
		}
		return "", &RepoUnreachableError{URL: repo.URL, Err: err}
	}
	return src, nil
}

// validateGitURL rejects anything that isn't https:// to prevent SSRF,
// local file reads, and git option injection (T2, T4).
func validateGitURL(u string) error { return clone.ValidateURL(u) }

// ValidateGitRef restricts refs to a conservative branch/tag-name charset
// before they flow into the fetchRef path. Exported so the web layer can
// reject bad input at the API boundary rather than letting a scan get
// enqueued and then fail at clone time.
func ValidateGitRef(ref string) error { return clone.ValidateRef(ref) }

func cloneOrFetch(
	ctx context.Context,
	retry gitRetry,
	url, dst string,
	fullClone bool,
	ref string,
	submodules submoduleOptions,
	emit func(Event),
) error {
	// Validate before emitting so a bad URL or ref does not log a
	// "$ git clone" line for a command that will never run.
	if err := validateGitURL(url); err != nil {
		return err
	}
	if err := clone.ValidateRef(ref); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dst, ".git")); err == nil {
		emit(Event{Kind: KindText, Text: "$ git fetch origin " + fetchTarget(ref) + " && reset"})
	} else {
		msg := "$ git clone " + url
		if !fullClone {
			msg += " (shallow)"
		}
		emit(Event{Kind: KindText, Text: msg})
	}
	options := clone.EnsureOptions{Full: fullClone}
	if submodules.recurse {
		emit(Event{Kind: KindText, Text: "$ git submodule update --init --recursive --depth 1"})
		options.RecurseSubmodules = true
		options.SubmoduleCredentialURLs = submodules.credentialURLs
		options.OnSubmoduleIssue = func(issue clone.SubmoduleIssue) {
			emit(Event{Kind: KindText, Text: submoduleIssueText(issue)})
		}
	}
	r := retry.toCloneWithNotify(emit)
	if err := clone.EnsureWithOptions(ctx, r, url, dst, ref, options); err != nil {
		// Unwrap so ensureClone's own UnreachableError wrap does not
		// double-prefix; the scan log records the git output verbatim.
		var ue *clone.UnreachableError
		if errors.As(err, &ue) {
			err = ue.Err
		}
		// Git words a missing ref differently per transport and locale, so ask
		// the remote directly whether it advertises the ref.
		if ref != "" && ctx.Err() == nil && remoteLacksRef(ctx, retry, url, dst, ref) {
			return &RefNotFoundError{URL: url, Ref: ref, Err: err}
		}
		// A cancellation landing after git failed would otherwise reach
		// ensureClone as an unreachable repository.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
	return nil
}

// remoteLacksRef reports whether url answers without advertising ref under
// any name git fetch expands it to. ls-remote matches patterns on any trailing
// path component, so its own match is not enough: "release" also lists
// refs/heads/topic/release. A commit ID names no ref, so it counts as missing
// only when the fetch did not bring it into dst either. The env matches the
// clone's own remote calls, and a refused insteadOf transport is retried with
// the URL pinned to itself as the clone does, so the probe reaches the remote
// the way the fetch did.
func remoteLacksRef(ctx context.Context, retry gitRetry, url, dst, ref string) bool {
	if clone.ValidCommit(ref) && commitReachable(ctx, dst, ref) {
		return false
	}
	env := []string{"GIT_TERMINAL_PROMPT=0", "GIT_PROTOCOL_FROM_USER=0"}
	if os.Getenv("GIT_ALLOW_PROTOCOL") == "" {
		env = append(env, "GIT_ALLOW_PROTOCOL=https")
	}
	probe := branchPickerRetry(retry)
	cmd := gitCommand{label: "ls-remote", env: env, args: []string{"ls-remote", "--", url, ref}}
	out, err := probe.do(ctx, cmd, nil)
	if err != nil && strings.Contains(out, "transport '") && strings.Contains(out, "' not allowed") {
		cmd.args = append([]string{"-c", "url." + url + ".insteadOf=" + url}, cmd.args...)
		out, err = probe.do(ctx, cmd, nil)
	}
	if err != nil {
		return false
	}
	names := []string{ref, "refs/" + ref, "refs/tags/" + ref, "refs/heads/" + ref, "refs/remotes/" + ref, "refs/remotes/" + ref + "/HEAD"}
	for line := range strings.SplitSeq(out, "\n") {
		if _, name, ok := strings.Cut(line, "\t"); ok && slices.Contains(names, strings.TrimSpace(name)) {
			return false
		}
	}
	return true
}

func submoduleIssueText(issue clone.SubmoduleIssue) string {
	reason := string(issue.Reason)
	switch issue.Reason {
	case clone.SubmoduleIssueFetchFailed:
		reason = "fetch failed"
	case clone.SubmoduleIssueDepthLimit:
		reason = "nested deeper than the submodule depth limit"
	case clone.SubmoduleIssueModuleLimit:
		reason = "over the submodule count limit"
	}
	text := "submodule " + issue.Path + " not fetched: " + reason
	if issue.URL != "" {
		text += " (" + issue.URL + ")"
	}
	if issue.Output != "" {
		text += "\n" + issue.Output
	}
	return text
}

func fetchTarget(ref string) string {
	if ref == "" {
		return "HEAD"
	}
	return ref
}

// ListRemoteBranches returns the branch names a remote advertises, for the
// add-repo form's branch picker. https-only (validated like clone) and
// best-effort: callers treat any error as "no suggestions" and fall back to
// free-text entry. GIT_TERMINAL_PROMPT=0 and an empty credential helper make
// a private repo fail fast instead of blocking on a credential prompt.
//
// A transient failure is retried, but on a deliberately tighter budget than
// a scan's: this runs inside a short request deadline, and the failure a
// user actually hits here is a mistyped host, which resolves to a transient
// marker. One extra attempt after ~200ms absorbs a genuine blip while
// keeping a typo's feedback prompt. An auth or not-found answer stays
// permanent and is never retried at all.
func ListRemoteBranches(ctx context.Context, cloneURL string) ([]string, error) {
	return clone.RemoteBranches(ctx, branchPickerRetry(gitRetry{}).resolved().toClone(), cloneURL)
}

// gitHead returns HEAD in dir, or "" when dir is not a git repository (e.g.
// a local-directory scan with no .git). Scan.Commit stays empty so
// downstream consumers know we have no reproducible pin, rather than
// receiving stderr as a fake SHA.
func gitHead(dir string) string { return clone.Head(context.Background(), dir) }

func git(ctx context.Context, args ...string) (string, error) {
	return gitWithEnv(ctx, "", nil, args...)
}

func gitWithEnv(ctx context.Context, dir string, env []string, args ...string) (string, error) {
	return clone.RunnerWithWaitDelay(gitWaitDelay)(ctx, dir, env, args...)
}
