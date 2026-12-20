# Antigravity backend

Scrutineer can drive Google's [Antigravity CLI](https://github.com/google-antigravity/antigravity-cli)
(`agy`) against Gemini API models instead of claude-code, selected with
`-backend antigravity` (or `backend: antigravity` in `scrutineer.yaml`). The
container, egress proxy, language profiles and workspace layout stay the same;
only the agent CLI exec'd inside the per-scan container changes.

## Setup

The runner image bundles the CLI (a glibc build, sha256-pinned in
`Dockerfile.runner`), so there is nothing to install. It is installed as
`/usr/local/bin/agy` because that is the binary name the harness execs.
Export a Gemini API key in the environment that reaches the container and
start scrutineer:

    export GEMINI_API_KEY=...
    go run ./cmd/scrutineer -skills ./skills -backend antigravity

or in `scrutineer.yaml`:

    backend: antigravity

`GEMINI_API_KEY` is passed through to the container as the credential.
`-model-base-url` maps to `GOOGLE_GEMINI_BASE_URL` for a Gemini-compatible
endpoint such as a proxy.

The antigravity backend requires the containerised runner. `--no-container`
with `-backend antigravity` is rejected at startup: the `agy` binary is in the
runner image, not on the host. The local fallback (`LocalClaude`) is
claude-only.

## Models

The pick list is whatever `AntigravityHarness.DefaultModels()` ships in the
pinned `harness` module. At the time of writing that is `gemini-4-neon`
(high), `gemini-4-carbon` (max) and `gemini-4-hydrogen` (mid). Treat these as
current examples, not fixed names: they move with the harness module. Pin ids
and tiers in a `models:` block in `scrutineer.yaml` when the model a scan
selects must not move under a harness bump. That pins the model choice only:
the price table and the effort mapping still come from the harness, so a bump
can change a scan's estimated cost or its effort level for the same model. To
bound spend, set a cost cap on the scan instead (see
[skills.md](skills.md#cost-cap)).

A tier already mapped on the Settings page wins over a `tier:` set in
`models:`. Adding a model with `tier: high` does not select it while the saved
`high` model is still configured, so update the tier on the Settings page too.

## How the backend maps

| Aspect | claude | antigravity |
| --- | --- | --- |
| Binary | `claude` | `agy` |
| Argv | `claude -p --output-format stream-json ...` | `agy --print=<prompt> --output-format stream-json --dangerously-skip-permissions --settings {"modelProvider":"gemini"}`, plus `--model`, `--effort` and `--conversation` when set |
| Skill staging | `./.claude/skills/{name}/SKILL.md` | `./.agents/skills/{name}/SKILL.md` |
| Project memory | `CLAUDE.md` | `AGENTS.md` |
| Egress hosts | `*.anthropic.com` | `generativelanguage.googleapis.com` |
| Credential env | `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` | `GEMINI_API_KEY` |
| State dir env | `CLAUDE_CONFIG_DIR` | `HOME` |
| Account-error phrases | claude usage/plan/access messages | Gemini quota and API key error messages |

`--dangerously-skip-permissions` grants the CLI every tool it exposes without
interactive confirmation. The container is the sandbox, the same posture the
other non-claude backends run under. The `--settings` value selects the Gemini
API key provider for this run without writing a settings file.

The activation prompt points explicitly at `./.agents/skills/{name}/SKILL.md`.

`-effort` is forwarded to `agy --effort`, which maps it onto the model's
thinking level. `agy` rejects a level above a default model's top, so the
harness lowers it first: Gemini 4 Carbon tops out at `high` and Gemini 4 Neon
and Hydrogen at `xhigh`. A custom model's effort passes through unchanged.

`agy` has no turn cap, so `-max-turns` is ignored, as it is for codex and
opencode.

`--conversation <id>` is appended whenever a run continues a captured session.
On a first scan that happens for its own follow-up turns: schema repair, the
refusal audit and the finalize turn after a cost cap. A retry resumes only a
failed or cost-capped scan that captured a session and ran on the same
backend. Other retries start fresh, including retries of cancelled scans and
of scans that ran on a different backend.

`agy` ignores the turn cap, so the finalize turn after a cost cap relies on a
10 minute wall-time bound that applies on every backend.

## State

`agy` keeps its conversations under `$HOME/.gemini` and has no variable to
relocate them. The harness therefore sets `HOME` to the per-scan state dir
(bind-mounted at `/harness-state`), so conversations survive for resume.

This moves more than conversations. The other backends run with `HOME=/tmp` on
the 256 MiB noexec tmpfs and relocate only their own state dir. On
antigravity the whole of `HOME` is the host bind mount, so tool caches and
dotfiles a run writes under `~` go to host disk with no size cap. They are
still there when a retry resumes the session.

## Egress

The backend adds one host to the egress allowlist,
`generativelanguage.googleapis.com`. `agy` also posts usage logs to
`play.googleapis.com`, which the backend deliberately leaves off. A refused
usage log does not stop a run. `-model-base-url` adds the override host to the
allowlist, the same as for the other backends.

That is the backend's own contribution, not the whole policy. In the default
mode the proxy also allows the forges, package registries and advisory sources
listed in [running.md](running.md#egress-proxy). The proxy is cooperative there
too: code that ignores `HTTPS_PROXY` can dial other hosts, `play.googleapis.com`
included, directly. Only `--hardened` enforces the allowlist, by putting the
scan on an `--internal` network whose only way out is the proxy (see
[running.md](running.md#hardened-mode)).

The threat-model T1 residual applies: `GEMINI_API_KEY` passes into the
container as an env var and is readable by in-container code. Use a key scoped
and budgeted for scanning.

## Known gaps

The stream parser (`AntigravityHarness.ParseStream`) maps `agy --output-format
stream-json` events onto the scan log. Lines it does not recognise pass
through as raw text so a CLI update remains visible. Each invocation is
reported as a single turn. Cost is estimated from token usage with the
harness price table rather than reported by the CLI.

Chat asks for read-only tools (Read, Grep, Glob), but only the claude backend
enforces that list. On antigravity, as on codex and opencode, the restriction
is stated in the prompt and backed by the container. `agy` runs with
`--dangerously-skip-permissions`, so content in a repository that steers the
agent could still write to the conversation's saved working copy, which later
turns read. Keep that in mind before using chat on untrusted repositories with
this backend.

## See also

- `docs/codex.md`: the codex backend, including the "Adding another backend"
  section that antigravity follows.
- `docs/copilot.md`: the copilot backend.
- `internal/worker/harness.go`: the `Harness` interface aliases. The concrete
  `AntigravityHarness` implementation is in the
  `github.com/alpha-omega-security/harness` module (`antigravity.go`).
