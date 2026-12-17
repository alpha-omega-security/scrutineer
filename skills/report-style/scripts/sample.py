#!/usr/bin/env python3
"""Sample a GitHub repository's recent issues and pull requests for report-style.

Writes samples.json in the working directory. Bodies are trimmed before the
model sees them: fenced code blocks and HTML comments are collapsed and each
body is capped, so a large paste costs a placeholder instead of its tokens.
Uses the public, unauthenticated GitHub API (two requests).
"""
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_ISSUES = 15
MAX_PULLS = 10
MAX_BODY_CHARS = 1500
MIN_BODY_CHARS = 80
MAX_HEADINGS = 12
MAX_HEADING_CHARS = 120
BOT = re.compile(r"(\[bot\]$|^dependabot|^renovate|^github-actions|^codecov)", re.I)
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING = re.compile(r"^#{1,6}\s+(.+)$", re.M)


def github_repo(url):
    parsed = urllib.parse.urlparse(url or "")
    if parsed.hostname != "github.com":
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    return parts[0], parts[1].removesuffix(".git")


def get(path):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "scrutineer-report-style"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def strip_comments(text):
    """Remove HTML comments in one pass. An unterminated comment is kept."""
    out, pos = [], 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        end = text.find("-->", start + 4)
        if end < 0:
            out.append(text[start:])
            break
        pos = end + 3
    return "".join(out)


def closes(line, fence):
    """A fence closes only with the same character, at least as long."""
    stripped = line.strip()
    return len(stripped) >= len(fence) and stripped == fence[0] * len(stripped)


def sanitize(body):
    """Drop comments and collapse code blocks to a line-count placeholder."""
    out, fence, count = [], None, 0
    for line in strip_comments(body or "").splitlines():
        if fence is None:
            opener = FENCE.match(line)
            if opener:
                fence, count = opener.group(1), 0
            else:
                out.append(line.rstrip())
        elif closes(line, fence):
            out.append(f"[code block: {count} lines]")
            fence = None
        else:
            count += 1
    if fence is not None:
        out.append(f"[code block: {count} lines]")
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()


def trim_body(body):
    """Sanitize, then cap the length."""
    text = sanitize(body)
    if len(text) > MAX_BODY_CHARS:
        text = text[:MAX_BODY_CHARS].rstrip() + "\n[truncated]"
    return text


def shape(item, kind, full_body):
    body = full_body or ""
    trimmed = trim_body(body)
    headings = [h.strip()[:MAX_HEADING_CHARS] for h in HEADING.findall(trimmed)]
    return {
        "kind": kind,
        "number": item.get("number"),
        "title": item.get("title", ""),
        "labels": [label.get("name", "") for label in item.get("labels") or []],
        "headings": headings[:MAX_HEADINGS],
        "words": len(body.split()),
        "body": trimmed,
    }


def human(item):
    login = (item.get("user") or {}).get("login", "")
    return login and not BOT.search(login) and len((item.get("body") or "").strip()) >= MIN_BODY_CHARS


def write(data):
    with open("samples.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def main():
    with open("context.json", encoding="utf-8") as f:
        ctx = json.load(f)
    repo = github_repo((ctx.get("repository") or {}).get("url"))
    if repo is None:
        write({"error": "report-style reads github.com repositories only"})
        return 0
    owner, name = (urllib.parse.quote(p, safe="") for p in repo)
    try:
        listed = get(f"/repos/{owner}/{name}/issues?state=closed&sort=updated&per_page=60")
        pulls = get(f"/repos/{owner}/{name}/pulls?state=closed&sort=updated&per_page=40")
    except (urllib.error.URLError, ValueError) as exc:
        write({"error": f"GitHub API: {exc}"})
        return 0
    issues = [i for i in listed if "pull_request" not in i and human(i)][:MAX_ISSUES]
    merged = [p for p in pulls if p.get("merged_at") and human(p)][:MAX_PULLS]
    samples = {
        "repository": f"{repo[0]}/{repo[1]}",
        "issues": [shape(i, "issue", i.get("body")) for i in issues],
        "pull_requests": [shape(p, "pull_request", p.get("body")) for p in merged],
    }
    write(samples)
    print(f"sampled {len(samples['issues'])} issues and {len(samples['pull_requests'])} pull requests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
