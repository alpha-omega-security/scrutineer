package web

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/git-pkgs/clone"
	"github.com/git-pkgs/clone/gogit"
	"github.com/git-pkgs/magic"

	"scrutineer/internal/db"
	"scrutineer/internal/worker"
)

// maxBrowserBytes caps the size of a single file rendered in the code
// browser; larger files render as a "too large" notice.
const maxBrowserBytes = 2 << 20

// repoBlob reads one file at <commit>:<path> from the worker's repo-cache,
// so historical commits resolve even after rescans move HEAD. Local (file://)
// repositories never populate the cache because scans copy them straight from
// disk, so their blobs are read from the local checkout's own history.
func (s *Server) repoBlob(w http.ResponseWriter, r *http.Request) {
	id64, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad repository id", http.StatusBadRequest)
		return
	}
	commit := r.PathValue("commit")
	// clone.ValidCommit accepts abbreviated SHAs (down to 4 hex chars)
	// because the code browser is fed user-clicked links that often carry
	// the short form. Contrast gitSHARE in finding_osv.go, which requires
	// a full 40/64-char hash because the OSV GIT range schema does.
	if !clone.ValidCommit(commit) {
		http.Error(w, "bad commit", http.StatusBadRequest)
		return
	}
	relPath := r.PathValue("path")
	cleanPath, ok := sanitizeBlobPath(relPath)
	if !ok {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}

	var repo db.Repository
	if err := s.DB.First(&repo, uint(id64)).Error; err != nil {
		http.NotFound(w, r)
		return
	}

	title := cleanPath + " · " + repo.Name
	local := repo.IsLocal()
	repoDir := worker.RepoCheckoutDir(s.Worker.DataDir, repo.URL)
	if local {
		repoDir = repo.LocalPath()
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); err != nil {
		s.render(w, r, "code_browser.html", map[string]any{
			pageTitleKey: title,
			"Repo":       repo,
			"Commit":     commit,
			"Path":       cleanPath,
			"Highlight":  parseHighlight(r.URL.Query().Get("line")),
			"Local":      local,
			"Missing":    true,
		})
		return
	}

	// EnsureCommit deepens the shallow cache clone; a local checkout already
	// carries its own history and is never fetched into.
	if !local {
		if err := s.Worker.EnsureCommitAt(r.Context(), repo.URL, repoDir, commit); err != nil {
			s.render(w, r, "code_browser.html", map[string]any{
				pageTitleKey: title,
				"Repo":       repo,
				"Commit":     commit,
				"Path":       cleanPath,
				"Highlight":  parseHighlight(r.URL.Query().Get("line")),
				"Error":      err.Error(),
			})
			return
		}
	}

	blob, err := gitShowBlob(r.Context(), repoDir, commit, cleanPath)
	if err != nil {
		s.render(w, r, "code_browser.html", map[string]any{
			pageTitleKey: title,
			"Repo":       repo,
			"Commit":     commit,
			"Path":       cleanPath,
			"Highlight":  parseHighlight(r.URL.Query().Get("line")),
			"Local":      local,
			"Error":      err.Error(),
		})
		return
	}
	renderable := renderableBlob(blob.Detection)
	content := ""
	if renderable {
		content = string(blob.Content)
	}

	s.render(w, r, "code_browser.html", map[string]any{
		pageTitleKey:  title,
		"Repo":        repo,
		"Commit":      commit,
		"Path":        cleanPath,
		"Highlight":   parseHighlight(r.URL.Query().Get("line")),
		"Unsupported": !renderable,
		"Truncated":   blob.Truncated,
		"Content":     content,
		"Language":    highlightLang(cleanPath, blob.Detection.Format),
		"Local":       local,
	})
}

// sanitizeBlobPath rejects absolute paths, traversal segments and NUL bytes,
// and returns the slash-form path safe to pass as a blob path to either
// reader. Also used by forge_link.go for its own path checks.
func sanitizeBlobPath(p string) (string, bool) { return clone.SanitizePath(p) }

// gitShowBlob reads through go-git (with a git-CLI fallback) at the code
// browser's fixed byte cap.
func gitShowBlob(ctx context.Context, repoDir, commit, blobPath string) (clone.BlobResult, error) {
	return gogit.InspectBlob(ctx, repoDir, commit, blobPath, maxBrowserBytes)
}

func renderableBlob(result magic.Result) bool {
	return result.Kind == magic.KindText && (result.Encoding == "" || result.Encoding == "utf-8")
}

// parseHighlight decodes `line=N` or `line=N-M` into an inclusive range.
// Returns (0, 0) when missing or malformed.
func parseHighlight(raw string) [2]int {
	if raw == "" {
		return [2]int{0, 0}
	}
	if a, b, ok := strings.Cut(raw, "-"); ok {
		x, e1 := strconv.Atoi(a)
		y, e2 := strconv.Atoi(b)
		if e1 != nil || e2 != nil || x <= 0 || y < x {
			return [2]int{0, 0}
		}
		return [2]int{x, y}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return [2]int{0, 0}
	}
	return [2]int{n, n}
}

// highlightLang returns the highlight.js language hint for path,
// falling back to the sniffed content format for extensionless files,
// or "" to let the library auto-detect.
func highlightLang(p, format string) string {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".go":
		return "go"
	case ".js", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	case ".rb":
		return "ruby"
	case ".java":
		return "java"
	case ".kt", ".kts":
		return "kotlin"
	case ".rs":
		return "rust"
	case ".swift":
		return "swift"
	case ".php":
		return "php"
	case ".c", ".h":
		return "c"
	case ".cc", ".cpp", ".cxx", ".hpp":
		return "cpp"
	case ".cs":
		return "csharp"
	case ".sh", ".bash":
		return "bash"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	case ".xml", ".html":
		return "xml"
	case ".css":
		return "css"
	case ".sql":
		return "sql"
	case ".md":
		return "markdown"
	case ".toml":
		return "toml"
	}
	switch format {
	case magic.FormatJSON:
		return "json"
	case magic.FormatXML, magic.FormatHTML, magic.FormatSVG:
		return "xml"
	}
	return ""
}
