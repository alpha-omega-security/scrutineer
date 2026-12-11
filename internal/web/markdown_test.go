package web

import (
	"strings"
	"testing"
)

func TestRenderMarkdown_codeBlock(t *testing.T) {
	src := "Some text\n\n```go\nfmt.Println(\"hello\")\n```\n"
	got := string(renderMarkdown(src))
	if !strings.Contains(got, "<code class=\"language-go\">") {
		t.Errorf("expected language-go code block, got:\n%s", got)
	}
	if !strings.Contains(got, "fmt.Println") {
		t.Errorf("expected code content preserved, got:\n%s", got)
	}
}

func TestRenderMarkdown_inlineCode(t *testing.T) {
	src := "Use `foo()` here."
	got := string(renderMarkdown(src))
	if !strings.Contains(got, "<code>foo()</code>") {
		t.Errorf("expected inline code, got:\n%s", got)
	}
}

func TestRenderMarkdown_escapsHTML(t *testing.T) {
	src := "Test <script>alert(1)</script> end"
	got := string(renderMarkdown(src))
	if strings.Contains(got, "<script>") {
		t.Errorf("raw HTML should be escaped, got:\n%s", got)
	}
}

func TestRenderMarkdown_dropsUnsafe(t *testing.T) {
	got := string(renderMarkdown("<div onclick=\"x\">hi</div>\n\n[x](javascript:alert(1)) ![y](vbscript:x) <img src=x onerror=alert(1)>"))
	for _, bad := range []string{"onclick", "javascript:", "vbscript:", "onerror", "<img src=x"} {
		if strings.Contains(got, bad) {
			t.Errorf("output keeps %q:\n%s", bad, got)
		}
	}
}

func TestRenderMarkdown_gfm(t *testing.T) {
	got := string(renderMarkdown("| a |\n|---|\n| 1 |\n\n~~gone~~ https://example.com\n\n- [x] done\n"))
	for _, want := range []string{"<table>", "<td>1</td>", "<del>gone</del>", `<a href="https://example.com">`, `<input checked="" disabled="" type="checkbox">`} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%s", want, got)
		}
	}
}

func TestRenderMarkdown_empty(t *testing.T) {
	got := string(renderMarkdown(""))
	if got != "" {
		t.Errorf("empty input should produce empty output, got:\n%q", got)
	}
}

// TestUnmark pins code-span delimiters dropped and literal backticks kept.
func TestUnmark(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"`buildQuery` formats the column list.", "buildQuery formats the column list."},
		{"Runs `` `id` `` through the shell.", "Runs `id` through the shell."},
		{"``a`b`` and `c`", "a`b and c"},
		{"`a``b`", "a``b"},
		{"Runs \\`id\\` through the shell.", "Runs \\`id\\` through the shell."},
		{"\\``foo`", "\\`foo"},
		{"\\\\`foo`", "\\\\foo"},
		{"`a\\`b`", "a\\b`"},
		{"a stray ` stays", "a stray ` stays"},
		{"unclosed `` run`", "unclosed `` run`"},
		{"no markdown", "no markdown"},
		{"", ""},
	} {
		if got := unmark(tt.in); got != tt.want {
			t.Errorf("unmark(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestRenderPoCMarkdown_captions(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string
	}{
		{"named fences", "```c filename=poc.c\nint main(){}\n```\n\n```sh filename=run.sh\ncc poc.c\n```\n", []string{"poc.c", "run.sh"}},
		{"unnamed fence", "```text\nERROR: overflow\n```\n", nil},
		{"fence inside a longer fence", "````md filename=doc.md\n```sh filename=inner.sh\n```\n````\n", []string{"doc.md"}},
		{"tilde fence", "~~~py filename=probe.py\nprint(1)\n~~~\n", []string{"probe.py"}},
		{"invalid path", "```sh filename=../escape.sh\nrm -rf /\n```\n", nil},
		{"indented code, not a fence", "    ```sh filename=run.sh\n", nil},
		{"no-break space does not close", "~~~txt filename=a.txt\n~~~\u00a0\n~~~sh filename=inner.sh\n~~~\n", []string{"a.txt"}},
		{"fence in a list item", "- step\n\n  ```sh filename=run.sh\n  ./a\n  ```\n", []string{"run.sh"}},
	}
	for _, tc := range cases {
		got := string(renderPoCMarkdown(tc.src))
		if n := strings.Count(got, "<p><code>"); n != len(tc.want) {
			t.Errorf("%s: %d captions, want %d:\n%s", tc.name, n, len(tc.want), got)
		}
		for _, name := range tc.want {
			if !strings.Contains(got, "<p><code>"+name+"</code></p>") {
				t.Errorf("%s: no caption for %s:\n%s", tc.name, name, got)
			}
		}
		if plain := string(renderMarkdown(tc.src)); strings.Count(got, "<pre>") != strings.Count(plain, "<pre>") {
			t.Errorf("%s: code blocks differ from renderMarkdown:\n%s\nvs\n%s", tc.name, got, plain)
		}
	}
}

func TestRenderPoCMarkdown_showsFileNames(t *testing.T) {
	got := string(renderPoCMarkdown("Run it:\n```sh filename=run.sh\n./parse < tiny.bin\n```\n"))
	for _, want := range []string{"<p>Run it:</p>", "<code>run.sh</code>", `<code class="language-sh">`, "./parse &lt; tiny.bin"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered PoC missing %q:\n%s", want, got)
		}
	}
}
