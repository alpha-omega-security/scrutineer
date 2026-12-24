package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/git-pkgs/clone"
	"gorm.io/gorm"

	"scrutineer/internal/db"
)

func repoCache(dataDir string) *clone.Cache {
	// One attempt via gitWithEnv, matching the pre-delegation git() call.
	// The default clone.Retry policy is 3 attempts with backoff, which would
	// hold w.cacheMutex(url) inside the code-browser HTTP handler for the
	// whole retry budget while a scan on the same repo waits.
	return &clone.Cache{
		Root:  filepath.Join(dataDir, "repo-cache"),
		Retry: gitRetry{attempts: 1}.toCloneWithNotify(nil),
	}
}

// RepoCacheRoot returns the persistent per-URL clone directory under
// dataDir. The cache survives scan cleanup so subsequent scans only
// fetch the delta; EnsureCommit deepens it on demand when the code
// browser asks for a commit that the shallow clone doesn't have.
func RepoCacheRoot(dataDir, url string) string {
	return repoCache(dataDir).Dir(url)
}

// RepoDiskUsage returns the on-disk size in bytes of the persistent
// clone cache for repo. Local repositories keep no managed copy (their
// source stays at LocalPath), and a repo that has never been scanned has
// no cache directory yet — both cases report 0.
func RepoDiskUsage(dataDir string, repo db.Repository) int64 {
	if repo.IsLocal() {
		return 0
	}
	return repoCache(dataDir).DiskBytes(repo.URL)
}

// refreshRepoDiskUsage recomputes the clone-cache size for one repository
// and stores it on the row, so the repo list can read the badge from a
// column instead of walking the filesystem per row (#126). Best-effort:
// called after a scan finishes, when the cache has just changed; a load or
// walk failure is logged and the stored value is left as-is. keepUpdatedAt
// writes through UpdateColumn, which leaves updated_at, the repository list's
// sort key, alone.
func (w *Worker) refreshRepoDiskUsage(repoID uint, keepUpdatedAt bool) {
	var repo db.Repository
	if err := w.DB.First(&repo, repoID).Error; err != nil {
		w.Log.Warn("disk usage refresh: load repo", "repo", repoID, "err", err)
		return
	}
	usage := RepoDiskUsage(w.DataDir, repo)
	q := w.DB.Model(&db.Repository{}).Where("id = ?", repoID)
	update := q.Update
	if keepUpdatedAt {
		update = q.UpdateColumn
	}
	if err := update("disk_bytes", usage).Error; err != nil {
		w.Log.Warn("disk usage refresh: store", "repo", repoID, "err", err)
	}
}

// BackfillRepoDiskUsage fills Repository.DiskBytes for remote repos that
// have no cached value yet, so the disk-usage badge shows immediately on
// upgrade instead of waiting for each repo's next scan. Runs once at
// startup. Only repos with disk_bytes = 0 are walked, so a second boot
// re-walks just the genuinely-empty ones (a single failed stat each);
// local repos are skipped entirely.
func BackfillRepoDiskUsage(gdb *gorm.DB, dataDir string) {
	var repos []db.Repository
	gdb.Where("disk_bytes = 0").Find(&repos)
	for _, repo := range repos {
		if repo.IsLocal() {
			continue
		}
		usage := RepoDiskUsage(dataDir, repo)
		if usage == 0 {
			continue
		}
		gdb.Model(&db.Repository{}).Where("id = ?", repo.ID).Update("disk_bytes", usage)
	}
}

// PrepareSrc populates workRoot/src from the shared per-URL clone cache and
// returns the cache HEAD commit. It is the exported entry point for callers
// outside the scan pipeline (the chat runner), and honours the PrepareRepoSrc
// test override so they stay hermetic too.
func (w *Worker) PrepareSrc(ctx context.Context, url, ref, workRoot string, emit func(Event)) (string, error) {
	if w.PrepareRepoSrc != nil {
		return w.PrepareRepoSrc(ctx, url, ref, workRoot, emit)
	}
	return w.prepareRepoSrc(ctx, url, ref, workRoot, emit)
}

// prepareRepoSrc updates the per-URL cache under a lock, copies the
// tree into workRoot/src, and returns the cache HEAD commit. Shallow
// by default; the code browser unshallows on demand when a historical
// commit is requested.
func (w *Worker) prepareRepoSrc(ctx context.Context, url, ref, workRoot string, emit func(Event)) (string, error) {
	return w.prepareRepoSrcWithOptions(ctx, url, ref, workRoot, RepoSrcOptions{}, emit)
}

// RepoSrcOptions selects how the shared clone cache is prepared for a scan.
type RepoSrcOptions struct {
	RecurseSubmodules bool
	FullHistory       bool
}

// repoCacheDir picks the cache directory for the options. Full history gets
// its own directory because CopyTree copies .git into every scan, so deepening
// the default cache would make every other scan copy the whole history.
func repoCacheDir(root string, options RepoSrcOptions) string {
	switch {
	case options.FullHistory && options.RecurseSubmodules:
		return filepath.Join(root, "full-history-with-submodules")
	case options.FullHistory:
		return filepath.Join(root, "full-history")
	case options.RecurseSubmodules:
		return filepath.Join(root, "with-submodules")
	}
	return root
}

func (w *Worker) prepareRepoSrcWithOptions(
	ctx context.Context,
	url, ref, workRoot string,
	options RepoSrcOptions,
	emit func(Event),
) (string, error) {
	mu := w.cacheMutex(url)
	mu.Lock()
	defer mu.Unlock()

	cacheRoot := repoCacheDir(RepoCacheRoot(w.DataDir, url), options)
	if err := os.MkdirAll(cacheRoot, dirPerm); err != nil {
		return "", err
	}
	cacheSrc, err := ensureCloneWithOptions(
		ctx, db.Repository{URL: url}, cacheRoot, options.FullHistory, ref,
		submoduleOptions{recurse: options.RecurseSubmodules, credentialURLs: w.SubmoduleCredentialURLs}, emit,
	)
	if err != nil {
		return "", err
	}
	commit := gitHead(cacheSrc)
	dst := filepath.Join(workRoot, "src")
	if err := os.RemoveAll(dst); err != nil {
		return "", err
	}
	if err := CopyTree(cacheSrc, dst); err != nil {
		return "", fmt.Errorf("copy repo cache: %w", err)
	}
	return commit, nil
}

// workspaceCapFor returns the workspace cap the runner for skillName enforces
// after clone, or 0 when it enforces none. Host-split skills run on the host
// where no cap applies.
func (w *Worker) workspaceCapFor(skillName string) int64 {
	r := w.Runner
	if s, ok := r.(HostSplitRunner); ok {
		r = s.runnerFor(skillName)
	}
	if c, ok := r.(ContainerRunner); ok && (c.Hardened || c.HardenedRuntimeOnly) {
		return HardenedWorkspaceCapBytes
	}
	return 0
}

// prepareSkillRepoSrc prepares the scan source. A full-history request falls
// back to a shallow clone both when the deepen fails and when the full-history
// workspace is over workspaceCap (0 means no cap), since the runner would
// otherwise refuse the scan.
func (w *Worker) prepareSkillRepoSrc(
	ctx context.Context,
	url, ref, workRoot string,
	options RepoSrcOptions,
	workspaceCap int64,
	emit func(Event),
) (string, error) {
	commit, err := w.prepareSkillRepoSrcOnce(ctx, url, ref, workRoot, options, emit)
	if err == nil && options.FullHistory && workspaceCap > 0 {
		err = checkWorkspaceCap(workRoot, workspaceCap)
	}
	if err == nil || !options.FullHistory || ctx.Err() != nil ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.As(err, new(*clone.RefNotFoundError)) {
		return commit, err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("full history unavailable (%v); continuing with a shallow clone", err)})
	if w.Log != nil {
		w.Log.Warn("full history unavailable; falling back to shallow", "url", url, "err", err)
	}
	options.FullHistory = false
	return w.prepareSkillRepoSrcOnce(ctx, url, ref, workRoot, options, emit)
}

func (w *Worker) prepareSkillRepoSrcOnce(
	ctx context.Context,
	url, ref, workRoot string,
	options RepoSrcOptions,
	emit func(Event),
) (string, error) {
	if w.PrepareRepoSrcWithOptions != nil {
		return w.PrepareRepoSrcWithOptions(ctx, url, ref, workRoot, options, emit)
	}
	if w.PrepareRepoSrc != nil {
		return w.PrepareRepoSrc(ctx, url, ref, workRoot, emit)
	}
	return w.prepareRepoSrcWithOptions(ctx, url, ref, workRoot, options, emit)
}

// EnsureCommit deepens the per-URL cache so commit becomes reachable.
// No-op when the commit is already present (the common case after the
// scan that recorded it) or the cache is missing. Acquires the per-URL
// lock so a concurrent scan does not race the fetch, and gives up waiting
// for it once ctx is done.
func (w *Worker) EnsureCommit(ctx context.Context, url, commit string) error {
	unlock, err := w.lockCacheContext(ctx, url)
	if err != nil {
		return err
	}
	defer unlock()
	return w.ensureCommitAt(ctx, url, filepath.Join(RepoCacheRoot(w.DataDir, url), "src"), strings.ToLower(commit))
}

// CheckoutForCommit picks the cache under the URL lock, so it sees a cache a concurrent scan just filled.
func (w *Worker) CheckoutForCommit(ctx context.Context, url, commit string) (string, error) {
	unlock, err := w.lockCacheContext(ctx, url)
	if err != nil {
		return "", err
	}
	defer unlock()
	commit = strings.ToLower(commit)
	src := RepoCheckoutDir(ctx, w.DataDir, url, commit)
	if _, err := os.Stat(filepath.Join(src, ".git")); err != nil {
		return src, nil
	}
	return src, w.ensureCommitAt(ctx, url, src, commit)
}

func (w *Worker) ensureCommitAt(ctx context.Context, url, src, commit string) error {
	if src == filepath.Join(RepoCacheRoot(w.DataDir, url), "src") {
		return repoCache(w.DataDir).EnsureCommit(ctx, url, commit)
	}
	return ensureCommitIn(ctx, gitRetry{attempts: 1}.toCloneWithNotify(nil), url, src, commit)
}

func RepoCheckoutDir(ctx context.Context, dataDir, url, commit string) string {
	root := RepoCacheRoot(dataDir, url)
	var clones []string
	for _, options := range []RepoSrcOptions{
		{},
		{FullHistory: true},
		{FullHistory: true, RecurseSubmodules: true},
		{RecurseSubmodules: true},
	} {
		src := filepath.Join(repoCacheDir(root, options), "src")
		if _, err := os.Stat(filepath.Join(src, ".git")); err != nil {
			continue
		}
		if commitReachable(ctx, src, commit) {
			return src
		}
		clones = append(clones, src)
	}
	if len(clones) > 0 {
		return clones[0]
	}
	return filepath.Join(root, "src")
}

// ensureCommitIn is clone.Cache.EnsureCommit for a non-default cache.
func ensureCommitIn(ctx context.Context, retry clone.Retry, url, src, commit string) error {
	if !clone.ValidCommit(commit) {
		return fmt.Errorf("invalid commit %q", commit)
	}
	if commitReachable(ctx, src, commit) {
		return nil
	}
	out, _ := gitWithEnv(ctx, src, nil, "rev-parse", "--is-shallow-repository")
	if strings.TrimSpace(out) != "true" {
		return nil
	}
	env := []string{"GIT_TERMINAL_PROMPT=0", "GIT_PROTOCOL_FROM_USER=0"}
	if os.Getenv("GIT_ALLOW_PROTOCOL") == "" {
		env = append(env, "GIT_ALLOW_PROTOCOL=https")
	}
	cmd := clone.Command{
		Label: "fetch",
		Dir:   src,
		Env:   env,
		Args:  []string{"-c", "core.longpaths=true", "fetch", "--unshallow", "--quiet", "--no-recurse-submodules", "origin"},
	}
	out, err := retry.Do(ctx, cmd)
	if _, rest, ok := strings.Cut(out, "transport '"); err != nil && ok && strings.Contains(rest, "' not allowed") {
		// A git config URL rewrite (insteadOf) can send this fetch over a blocked protocol; retry with the HTTPS URL forced.
		cmd.Args = append([]string{"-c", "url." + url + ".insteadOf=" + url}, cmd.Args...)
		out, err = retry.Do(ctx, cmd)
	}
	if err != nil {
		return fmt.Errorf("unshallow %s: %s: %w", clone.RedactURL(url), strings.TrimSpace(out), err)
	}
	return nil
}

func commitReachable(ctx context.Context, dir, commit string) bool {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "cat-file", "-e", commit+"^{commit}")
	return cmd.Run() == nil
}
