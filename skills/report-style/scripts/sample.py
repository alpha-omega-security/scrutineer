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
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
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


def fence_opener(line):
    """Return the fence a line opens, or None. A backtick fence's info string
    cannot contain a backtick, so a line like ```code``` is not an opener."""
    match = FENCE.match(line)
    if not match:
        return None
    fence, info = match.group(1), match.group(2)
    if fence[0] == "`" and "`" in info:
        return None
    return fence


def closes(line, fence):
    """A fence closes only with the same character, at least as long and
    indented by at most three spaces."""
    indent = len(line) - len(line.lstrip(" "))
    stripped = line.strip()
    return (
        indent <= 3
        and not line.lstrip(" ").startswith("\t")
        and len(stripped) >= len(fence)
        and stripped == fence[0] * len(stripped)
    )


def strip_comments(text, last_close):
    """Remove the HTML comments that open in text, a line outside any fence.
    Returns the kept text and whether a comment stays open past the line.
    last_close is where the body's last "-->" ends, relative to this line, so
    an unterminated comment is kept as text without rescanning the body."""
    out, pos = [], 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            out.append(text[pos:])
            return "".join(out), False
        out.append(text[pos:start])
        end = text.find("-->", start + 4)
        if end >= 0:
            pos = end + 3
            continue
        if last_close < start + 4:
            out.append(text[start:])
            return "".join(out), False
        return "".join(out), True


def sanitize(body):
    """Drop HTML comments outside code and collapse fenced code blocks to a
    line-count placeholder, in one pass over the body."""
    body = body or ""
    last_close = body.rfind("-->")
    out, fence, count, in_comment, offset = [], None, 0, False, 0
    for raw in body.splitlines(keepends=True):
        line = raw.rstrip("\r\n")
        line_offset, offset = offset, offset + len(raw)
        if fence is not None:
            if closes(line, fence):
                out.append(f"[code block: {count} lines]")
                fence = None
            else:
                count += 1
            continue
        if in_comment:
            end = line.find("-->")
            if end < 0:
                continue
            in_comment = False
            line_offset += end + 3
            line = line[end + 3:]
            if not line.strip():
                continue
        else:
            opener = fence_opener(line)
            if opener:
                fence, count = opener, 0
                continue
        relative_close = last_close - line_offset if last_close >= 0 else -1
        kept, in_comment = strip_comments(line, relative_close)
        out.append(kept.rstrip())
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


def transient(exc):
    """Report whether a GitHub API failure may pass on retry: a rate limit
    (403 or 429), a server error or a network failure. A missing or private
    repository (404) will not."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (403, 429) or exc.code >= 500
    return True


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
    except (OSError, ValueError) as exc:
        write({"error": f"GitHub API: {exc}", "transient": transient(exc)})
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
