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
BOT = re.compile(r"(\[bot\]$|^dependabot|^renovate|^github-actions|^codecov)", re.I)
FENCE = re.compile(r"^(```|~~~)")
COMMENT = re.compile(r"<!--.*?-->", re.S)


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


def trim_body(body):
    """Collapse code blocks and comments, then cap the length."""
    text = COMMENT.sub("", body or "")
    out, block = [], None
    for line in text.splitlines():
        if FENCE.match(line.strip()):
            if block is None:
                block = 0
                continue
            out.append(f"[code block: {block} lines]")
            block = None
            continue
        if block is not None:
            block += 1
            continue
        out.append(line.rstrip())
    if block is not None:
        out.append(f"[code block: {block} lines]")
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()
    if len(text) > MAX_BODY_CHARS:
        text = text[:MAX_BODY_CHARS].rstrip() + "\n[truncated]"
    return text


def shape(item, kind, full_body):
    body = full_body or ""
    return {
        "kind": kind,
        "number": item.get("number"),
        "title": item.get("title", ""),
        "labels": [label.get("name", "") for label in item.get("labels") or []],
        "headings": re.findall(r"^#{1,6}\s+(.+)$", COMMENT.sub("", body), re.M)[:12],
        "words": len(body.split()),
        "body": trim_body(body),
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
