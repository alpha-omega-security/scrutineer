package web

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/git-pkgs/clone"
	"github.com/git-pkgs/magic"

	"scrutineer/internal/db"
	"scrutineer/internal/testutil"
	"scrutineer/internal/worker"
)

func TestValidCommit(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"abcd", true},
		{strings.Repeat("a", 40), true},
		{strings.Repeat("a", 64), true},
		{"abc", false},
		{strings.Repeat("a", 65), false},
		{"abcg", false},
		{"ABCDEF12", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := clone.ValidCommit(tc.in); got != tc.want {
			t.Errorf("ValidCommit(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestSanitizeBlobPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"lib/x.rb", "lib/x.rb", true},
		{"a/b/c.go", "a/b/c.go", true},
		{"./a.go", "a.go", true},
		{"", "", false},
		{"../etc/passwd", "", false},
		{"a/../b", "", false},
		{"a/./b", "a/b", true},
		{"/etc/passwd", "", false},
		{"a\x00b", "", false},
		{"..", "", false},
		{".", "", false},
	}
	for _, c := range cases {
		got, ok := sanitizeBlobPath(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("sanitizeBlobPath(%q) = (%q,%v), want (%q,%v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestParseHighlight(t *testing.T) {
	cases := []struct {
		in   string
		want [2]int
	}{
		{"", [2]int{0, 0}},
		{"5", [2]int{5, 5}},
		{"5-10", [2]int{5, 10}},
		{"0", [2]int{0, 0}},
		{"-3", [2]int{0, 0}},
		{"5-2", [2]int{0, 0}},
		{"abc", [2]int{0, 0}},
	}
	for _, c := range cases {
		if got := parseHighlight(c.in); got != c.want {
			t.Errorf("parseHighlight(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestHighlightLang(t *testing.T) {
	cases := []struct {
		path   string
		format string
		want   string
	}{
		{"main.go", "", "go"},
		{"lib/foo.RB", "", "ruby"},
		{"config.json", magic.FormatText, "json"},
		{"Pipfile.lock", magic.FormatJSON, "json"},
		{".eslintrc", magic.FormatJSON, "json"},
		{"pom", magic.FormatXML, "xml"},
		{"index", magic.FormatHTML, "xml"},
		{"logo", magic.FormatSVG, "xml"},
		{"README", magic.FormatText, ""},
		{"README", "", ""},
	}
	for _, c := range cases {
		if got := highlightLang(c.path, c.format); got != c.want {
			t.Errorf("highlightLang(%q, %q) = %q, want %q", c.path, c.format, got, c.want)
		}
	}
}

// seedRepoCache makes a real git repo at the cache path the handler will
// resolve, with two commits so `git show <commit>:<path>` works for both.
func seedRepoCache(t *testing.T, dataDir, url string) (commit1, commit2 string) {
	t.Helper()
	return seedGitRepo(t, filepath.Join(worker.RepoCacheRoot(dataDir, url), "src"))
}

// seedGitRepo makes a real git repo at dir with two commits of hello.go.
func seedGitRepo(t *testing.T, cacheSrc string) (commit1, commit2 string) {
	t.Helper()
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
	if err := os.WriteFile(filepath.Join(cacheSrc, "hello.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheSrc, "image.png"), []byte("\x89PNG\r\n\x1a\ncontent without nul"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "hello.go", "image.png")
	run("commit", "--quiet", "-m", "first")
	commit1 = run("rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(cacheSrc, "hello.go"), []byte("package main\n\nfunc main() { println(\"hi\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "hello.go")
	run("commit", "--quiet", "-m", "second")
	commit2 = run("rev-parse", "HEAD")
	return commit1, commit2
}

func TestRepoBlob_doesNotRenderUnsupportedContent(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	s, done := newTestServer(t)
	defer done()

	dataDir := t.TempDir()
	s.Worker = &worker.Worker{DataDir: dataDir}

	repo := db.Repository{URL: "https://example.com/foo", Name: "foo"}
	s.DB.Create(&repo)
	commit, _ := seedRepoCache(t, dataDir, repo.URL)

	id := strconv.FormatUint(uint64(repo.ID), 10)
	req := localReq("GET", "/repositories/"+id+"/blob/"+commit+"/image.png")
	req.SetPathValue("id", id)
	req.SetPathValue("commit", commit)
	req.SetPathValue("path", "image.png")
	rec := httptest.NewRecorder()
	s.repoBlob(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "not UTF-8 text") {
		t.Errorf("body missing unsupported-content notice:\n%s", body)
	}
	if strings.Contains(body, "content without nul") {
		t.Errorf("body rendered unsupported content:\n%s", body)
	}
}

func TestRepoBlob_servesHistoricalCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	s, done := newTestServer(t)
	defer done()

	dataDir := t.TempDir()
	s.Worker = &worker.Worker{DataDir: dataDir}

	repo := db.Repository{URL: "https://example.com/foo", Name: "foo"}
	s.DB.Create(&repo)
	c1, c2 := seedRepoCache(t, dataDir, repo.URL)

	check := func(commit, want string) {
		t.Helper()
		req := localReq("GET", "/repositories/"+strconv.FormatUint(uint64(repo.ID), 10)+"/blob/"+commit+"/hello.go")
		req.SetPathValue("id", strconv.FormatUint(uint64(repo.ID), 10))
		req.SetPathValue("commit", commit)
		req.SetPathValue("path", "hello.go")
		rec := httptest.NewRecorder()
		s.repoBlob(rec, req)
		if rec.Code != 200 {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("body missing %q for commit %s:\n%s", want, commit, rec.Body.String())
		}
	}
	check(c1, "func main() {}")
	check(c2, "println")

	req := localReq("GET", "/repositories/"+strconv.FormatUint(uint64(repo.ID), 10)+"/blob/"+c2+"/hello.go")
	req.SetPathValue("id", strconv.FormatUint(uint64(repo.ID), 10))
	req.SetPathValue("commit", c2)
	req.SetPathValue("path", "hello.go")
	rec := httptest.NewRecorder()
	s.repoBlob(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, `<script src="/static/code_browser.js" defer></script>`) {
		t.Errorf("body missing external code_browser.js script tag:\n%s", body)
	}
	if strings.Contains(body, "balanceSpansAtNewlines") {
		t.Errorf("body still contains inline JS (CSP would block it):\n%s", body)
	}
}

func TestRepoBlob_readsFullHistoryCacheWhenDefaultIsMissing(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	s, done := newTestServer(t)
	defer done()

	// t.TempDir's long path exceeds Git for Windows' path limit.
	dataDir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dataDir) })
	s.Worker = &worker.Worker{DataDir: dataDir}

	repo := db.Repository{URL: "https://example.com/investigated", Name: "investigated"}
	s.DB.Create(&repo)
	root := worker.RepoCacheRoot(dataDir, repo.URL)
	c1, _ := seedGitRepo(t, filepath.Join(root, "full-history-with-submodules", "src"))
	if _, err := os.Stat(filepath.Join(root, "src")); !os.IsNotExist(err) {
		t.Fatalf("default cache should be absent: %v", err)
	}

	id := strconv.FormatUint(uint64(repo.ID), 10)
	req := localReq("GET", "/repositories/"+id+"/blob/"+c1+"/hello.go")
	req.SetPathValue("id", id)
	req.SetPathValue("commit", c1)
	req.SetPathValue("path", "hello.go")
	rec := httptest.NewRecorder()
	s.repoBlob(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "func main() {}") {
		t.Errorf("blob from the full-history cache not served:\n%s", rec.Body.String())
	}
}

func TestRepoBlob_rejectsBadInputs(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Worker = &worker.Worker{DataDir: t.TempDir()}
	repo := db.Repository{URL: "https://example.com/foo", Name: "foo"}
	s.DB.Create(&repo)

	id := strconv.FormatUint(uint64(repo.ID), 10)
	cases := []struct {
		commit, path string
		wantStatus   int
	}{
		{"NOTHEX", "a.go", 400},
		{"abc123", "../x", 400},
		{"abc123", "", 400},
	}
	for _, c := range cases {
		req := localReq("GET", "/repositories/"+id+"/blob/"+c.commit+"/"+c.path)
		req.SetPathValue("id", id)
		req.SetPathValue("commit", c.commit)
		req.SetPathValue("path", c.path)
		rec := httptest.NewRecorder()
		s.repoBlob(rec, req)
		if rec.Code != c.wantStatus {
			t.Errorf("commit=%q path=%q: status = %d, want %d", c.commit, c.path, rec.Code, c.wantStatus)
		}
	}
}

func TestGitShowBlob_capsAtMaxBrowserBytes(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = testutil.GitEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "--quiet", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	big := bytes.Repeat([]byte("a"), maxBrowserBytes+1024)
	if err := os.WriteFile(filepath.Join(dir, "big.txt"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "big.txt")
	run("commit", "--quiet", "-m", "big")
	cmd := exec.Command("git", "-C", dir, "rev-parse", "HEAD")
	cmd.Env = testutil.GitEnv()
	headOut, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.TrimSpace(string(headOut))

	blob, err := gitShowBlob(context.Background(), dir, commit, "big.txt")
	if err != nil {
		t.Fatalf("gitShowBlob: %v", err)
	}
	if !renderableBlob(blob.Detection) {
		t.Errorf("expected renderable detection, got %+v", blob.Detection)
	}
	if !blob.Truncated {
		t.Error("expected truncated=true")
	}
	if len(blob.Content) != maxBrowserBytes {
		t.Errorf("len(content) = %d, want %d", len(blob.Content), maxBrowserBytes)
	}
}

func TestGitShowBlob_readsWithoutGitOnPath(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	commitBlob(t, dir, "fixture", []byte("content"))
	commit := headCommit(t, dir)
	t.Setenv("PATH", t.TempDir())

	blob, err := gitShowBlob(context.Background(), dir, commit, "fixture")
	if err != nil {
		t.Fatalf("gitShowBlob: %v", err)
	}
	if string(blob.Content) != "content" || blob.Truncated {
		t.Errorf("blob = (%q, truncated %v), want complete content", blob.Content, blob.Truncated)
	}
}

func TestGitShowBlob_classifiesContent(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tests := []struct {
		name         string
		content      []byte
		wantKind     magic.Kind
		wantEncoding string
		wantRender   bool
	}{
		{name: "UTF-8", content: []byte("hello, world\n"), wantKind: magic.KindText, wantEncoding: "utf-8", wantRender: true},
		{name: "empty", content: []byte{}, wantKind: magic.KindText, wantRender: true},
		{name: "PNG without NUL", content: []byte("\x89PNG\r\n\x1a\npayload"), wantKind: magic.KindBinary},
		{name: "invalid UTF-8", content: []byte{0xff, 'x'}, wantKind: magic.KindUnknown},
		{name: "UTF-16LE", content: []byte{0xff, 0xfe, 'h', 0, 'i', 0}, wantKind: magic.KindText, wantEncoding: "utf-16le"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			commitBlob(t, dir, "fixture", tt.content)

			blob, err := gitShowBlob(context.Background(), dir, headCommit(t, dir), "fixture")
			if err != nil {
				t.Fatalf("gitShowBlob: %v", err)
			}
			if blob.Detection.Kind != tt.wantKind {
				t.Errorf("Kind = %q, want %q", blob.Detection.Kind, tt.wantKind)
			}
			if blob.Detection.Encoding != tt.wantEncoding {
				t.Errorf("Encoding = %q, want %q", blob.Detection.Encoding, tt.wantEncoding)
			}
			if got := renderableBlob(blob.Detection); got != tt.wantRender {
				t.Errorf("renderableBlob() = %v, want %v", got, tt.wantRender)
			}
		})
	}
}

func TestGitShowBlob_rendersSplitUTF8PrefixAsText(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	content := bytes.Repeat([]byte("a"), maxBrowserBytes-1)
	content = append(content, []byte("éx")...)
	commitBlob(t, dir, "split.txt", content)

	blob, err := gitShowBlob(context.Background(), dir, headCommit(t, dir), "split.txt")
	if err != nil {
		t.Fatalf("gitShowBlob: %v", err)
	}
	if !blob.Truncated {
		t.Fatal("expected truncated=true")
	}
	if blob.Detection.Kind != magic.KindText || blob.Detection.Encoding != magic.EncodingUTF8 || blob.Detection.Reason != magic.ReasonNeedMore {
		t.Errorf("Detection = %+v, want utf-8 text needing more bytes", blob.Detection)
	}
	if !renderableBlob(blob.Detection) {
		t.Error("expected split UTF-8 prefix to render")
	}
}

func commitBlob(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = testutil.GitEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "--quiet", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", name)
	runGit("commit", "--quiet", "-m", "fixture")
}

func headCommit(t *testing.T, dir string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "rev-parse", "HEAD")
	cmd.Env = testutil.GitEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestRepoBlob_rendersMissingNoticeWhenNoCache(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Worker = &worker.Worker{DataDir: t.TempDir()}
	repo := db.Repository{URL: "https://example.com/never-scanned", Name: "n"}
	s.DB.Create(&repo)

	id := strconv.FormatUint(uint64(repo.ID), 10)
	req := localReq("GET", "/repositories/"+id+"/blob/abc123/a.go")
	req.SetPathValue("id", id)
	req.SetPathValue("commit", "abc123")
	req.SetPathValue("path", "a.go")
	rec := httptest.NewRecorder()
	s.repoBlob(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "No local clone") {
		t.Errorf("body missing 'No local clone' notice:\n%s", body)
	}
	if strings.Contains(body, "View on forge") {
		t.Errorf("body should not contain forge link for unknown host:\n%s", body)
	}
}

func TestRepoBlob_rendersForgeLinkInMissingState(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Worker = &worker.Worker{DataDir: t.TempDir()}
	repo := db.Repository{
		URL:     "https://github.com/owner/repo",
		HTMLURL: "https://github.com/owner/repo",
		Name:    "repo",
	}
	s.DB.Create(&repo)

	id := strconv.FormatUint(uint64(repo.ID), 10)
	req := localReq("GET", "/repositories/"+id+"/blob/abc123/a.go")
	req.SetPathValue("id", id)
	req.SetPathValue("commit", "abc123")
	req.SetPathValue("path", "a.go")
	rec := httptest.NewRecorder()
	s.repoBlob(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "https://github.com/owner/repo/blob/abc123/a.go") {
		t.Errorf("body missing forge blob link:\n%s", body)
	}
	if !strings.Contains(body, "https://github.com/owner/repo/commit/abc123") {
		t.Errorf("body missing forge commit link:\n%s", body)
	}
}

func repoBlobRequest(s *Server, repoID uint, commit, path string) *httptest.ResponseRecorder {
	id := strconv.FormatUint(uint64(repoID), 10)
	req := localReq("GET", "/repositories/"+id+"/blob/"+commit+"/"+path)
	req.SetPathValue("id", id)
	req.SetPathValue("commit", commit)
	req.SetPathValue("path", path)
	rec := httptest.NewRecorder()
	s.repoBlob(rec, req)
	return rec
}

func TestRepoBlob_readsLocalRepositoryHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	s, done := newTestServer(t)
	defer done()
	// An empty data dir proves the blob is not read from the repo cache.
	s.Worker = &worker.Worker{DataDir: t.TempDir()}

	local := t.TempDir()
	c1, c2 := seedGitRepo(t, local)
	// An uncommitted edit stands in for a dirty checkout at scan time.
	if err := os.WriteFile(filepath.Join(local, "hello.go"), []byte("package main\n\n// uncommitted edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := db.Repository{URL: "file://" + local, Name: "local"}
	s.DB.Create(&repo)

	for commit, want := range map[string]string{c1: "func main() {}", c2: "println"} {
		rec := repoBlobRequest(s, repo.ID, commit, "hello.go")
		if rec.Code != 200 {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q for commit %s:\n%s", want, commit, body)
		}
		if strings.Contains(body, "uncommitted edit") {
			t.Errorf("body rendered working-tree content for commit %s:\n%s", commit, body)
		}
		if strings.Contains(body, "No local clone") {
			t.Errorf("body rendered the cache notice for a local repository:\n%s", body)
		}
		if !strings.Contains(body, "Local repositories show committed content") {
			t.Errorf("body missing the committed-content note:\n%s", body)
		}
	}
}

func TestRepoBlob_localRepositoryWithoutGitExplainsWhy(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Worker = &worker.Worker{DataDir: t.TempDir()}

	local := t.TempDir()
	if err := os.WriteFile(filepath.Join(local, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := db.Repository{URL: "file://" + local, Name: "plain"}
	s.DB.Create(&repo)

	rec := repoBlobRequest(s, repo.ID, "abc123", "a.go")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "no longer exists or is no longer a git repository") {
		t.Errorf("body missing the missing-repository notice:\n%s", body)
	}
	if strings.Contains(body, "No local clone") {
		t.Errorf("body rendered the cache notice for a local repository:\n%s", body)
	}
}

func TestRepoBlob_localRepositoryMissingCommitExplainsWhy(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	s, done := newTestServer(t)
	defer done()
	s.Worker = &worker.Worker{DataDir: t.TempDir()}

	local := t.TempDir()
	seedGitRepo(t, local)
	repo := db.Repository{URL: "file://" + local, Name: "local"}
	s.DB.Create(&repo)

	rec := repoBlobRequest(s, repo.ID, "0123456789abcdef0123456789abcdef01234567", "hello.go")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Could not load this file") || !strings.Contains(body, "may no longer exist") {
		t.Errorf("body missing the missing-commit explanation:\n%s", body)
	}
}
