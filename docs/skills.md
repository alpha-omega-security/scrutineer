# Skills

Every scan scrutineer runs is a [claude-code skill](https://agentskills.io): a directory containing a `SKILL.md` (YAML frontmatter plus a markdown body), an optional `schema.json` describing the report it writes, and any helper scripts the body refers to. Scrutineer stages the skill into a workspace next to a clone of the target repository, invokes `claude -p` with the skill loaded, validates and parses whatever the skill wrote to its output file, and stores the result against the scan row.

Adding a scan type is a directory drop. No Go changes are needed unless you want a new typed parser for the output.

## The default pipeline

Adding a repository enqueues `triage`, which classifies its source and selects the skills to run. Metadata and package lookups run alongside security analysis; `recon` finds focus areas that fan out into deep-dive audits after `threat-model` completes. The catalogue below includes both automatically selected and on-demand skills.

Edit `skills/triage/SKILL.md` to change the default selection. Workspace [path filtering](#path-filtering) and [reproduction capture](#the-workspace-at-runtime) apply to individual scans.

## Bundled skills

These live in `skills/` and are embedded in the Scrutineer executable. At startup the binary materialises them into a content-addressed directory below the data root, preserving the ordinary disk-backed staging path for scripts, references, and schemas without requiring a source checkout. Passing `-skills ./skills` is still supported and overrides same-named bundled skills, which is useful while developing them locally.

| Skill | What it does |
|---|---|
| `triage` | Default pipeline orchestrator. Classifies the repo, enqueues the appropriate scan set via the scrutineer API, and re-verifies any findings already reported upstream. Edit its body to change what runs by default. |
| `reflect` | Automatically queued after successful root default-branch triage; waits for that invocation's compatible child scans to settle, then extracts [bounded operational notes](transcript-reflection.md) into the repository threat model. Disable the skill to disable automatic reflection. |
| `metadata` | Fetches description, default branch, languages, license, stars, archived status, and icon from repos.ecosyste.ms. |
| `repo-overview` | Runs `brief --json` for a structured project summary used by other skills as orientation. |
| `embedded-native` | Runs Brief at the repository root and each initialized shallow Git submodule to map native languages, extension bridges, build tools, manifests, and dependencies. Runs when triage finds native-extension, submodule, or mixed native-language signals. |
| `packages` | Looks up every published package the repository produces across all registries, with download and dependent counts, plus supply-chain risk flags. |
| `advisories` | Fetches published GitHub Security Advisory (GHSA) and Common Vulnerabilities and Exposures (CVE) records that affect any of those packages. |
| `dependencies` | Indexes every manifest and lockfile in the tree with `git-pkgs list`. |
| `sbom` | Generates a CycloneDX SBOM with `git-pkgs sbom`. |
| `subprojects` | Enumerates monorepo packages and workspaces so deep-dive scans can be scoped to a subpath. |
| `maintainers` | Identifies who actually maintains the repo and the best contact route for a security report, distinguishing leads from drive-by contributors and bots. |
| `report-style` | Samples a github.com repository's recent closed issues and merged pull requests, with fenced code blocks collapsed and long bodies cut. It writes a short style file with the layout, length and tone of its reports. `disclose` and `public-issue` shape their drafts to the newest one when the project has no maintainer report guidelines. It covers presentation only. Triage runs it for github.com repositories. A rate-limited or unreachable GitHub API fails the scan. The next triage runs it again unless an earlier run already finished at the same commit, whose result then stands. A non-GitHub host or too few samples finish with an error report. |
| `posture` | Scores readiness to receive a vulnerability report: SECURITY.md, private vulnerability reporting, prior advisories, scanning workflows. |
| `compliance` | Audits the repository against the OpenSSF Baseline controls with `darnit`, resolves the controls darnit defers to LLM analysis or could not verify without a forge token, and records the per-control verdicts plus the attained Baseline level on the repository. Run on demand. |
| `forensics` | Builds a read-only compromise timeline and evidence bundle from local Git history and public forge/archive records. Run on demand after suspected maintainer, account, release, or source-history compromise. |
| `variants` | Starting from one confirmed finding, searches the current repository for distinct, high-confidence sibling instances of the same root cause. Run on demand; it does not scan dependents. |
| `audit-injection` | Focused static audit for attacker-controlled data reaching command execution, dynamic evaluation, unsafe deserialization, or server-side template execution. Uses ecosystem-specific reference notes and runs on demand. |
| `audit-exfil` | Focused static audit for attacker-controlled reads, requests, parsers, or error paths that can disclose files, metadata, secrets, or internal responses. Uses ecosystem-specific reference notes and runs on demand. |
| `audit-authz` | Focused static audit for insecure direct object references (IDOR), tenant-isolation failures, missing or fail-open guards, privilege escalation, and unverified claims used for authorization. Uses ecosystem and GraphQL reference notes and runs on demand. |
| `audit-pii` | Focused static audit for real personal or customer-identifying data committed to source or exposed through logs, URLs, telemetry, exports, and responses. Distinguishes concrete exposure from synthetic examples, reserved addresses, and public author metadata; runs on demand. |
| `audit-memory` | Focused static audit for reachable memory corruption in first-party C, C++, unsafe Rust, native extensions, and FFI boundaries. Requires complete primitive-hit accounting and keeps library, CLI, parser, and foreign-runtime boundaries separate. Triage selects it through the `embedded-iot`, `file-parser`, `mobile` and `unsafe-rust` modes; otherwise it runs on demand. |
| `audit-unsafe-rust` | Focused static soundness audit of first-party unsafe Rust, applying the proof-obligation review method from [google/rust-skills](https://github.com/google/rust-skills/tree/main/unsafe_rust_review) (vendored under `references/`, see the skill's `UPSTREAM.md`). Files only safe-API-reachable undefined behavior; missing or weak `# Safety` docs go in the evidence lists, not findings. Triage selects it through the `unsafe-rust` mode; otherwise it runs on demand. |
| `audit-package-manager` | Audits package manager clients, registries, and proxies against a bundled threat model. Triage selects it from source evidence; findings remain separate from design properties and unresolved assumptions. |
| `audit-web` | Audits web sessions, browser origins, uploads and workflow state against a bundled threat model informed by the OWASP Application Security Verification Standard (ASVS). Triage selects it from source evidence. |
| `audit-embedded` | Audits firmware updates, rollback protection, boot chain, provisioning, device credentials, debug interfaces and device communication against a bundled threat model informed by the OWASP IoT Security Verification Standard (ISVS). Triage selects it from source evidence. |
| `audit-build-tooling` | Audits build systems, task runners and developer tools for workspace trust and auto-execution, configuration precedence, build cache integrity, plugin resolution and secret exposure against a bundled SLSA-informed threat model. Triage selects it from source evidence. |
| `audit-file-parser` | Audits first-party parsers and file processors for hostile-input resource exhaustion, length and offset handling, archive extraction, format confusion, external references and malformed-input failures against a bundled CWE-referenced threat model. Triage selects it from source evidence. |
| `audit-mobile` | Audits first-party mobile applications for local data storage, keys, authentication and sessions, network trust, exported components and deep links, WebView bridges and dependency exposure against a bundled threat model informed by the OWASP Mobile Application Security Verification Standard (MASVS). Triage selects it from source evidence. |
| `audit-crypto` | Audits first-party code that implements or composes cryptography for nonce and key reuse, unauthenticated ciphertext, weak key derivation and randomness, secret-dependent comparison, algorithm downgrade, signature and certificate verification, and post-quantum and hybrid construction errors against a bundled CWE-referenced threat model. Triage selects it from source evidence. |
| `crypto-inventory` | Inventories each use of cryptography with its purpose, algorithm, providing library and version, and whether that library offers a post-quantum or hybrid alternative, plus formats and configuration that fix an algorithm or key size. Its output is an inventory with a post-quantum status; findings come from `audit-crypto`. Runs on demand. |
| `cna-match` | Matches the repository to its CVE Numbering Authority so disclosures route to the right contact. |
| `semgrep` | Runs semgrep with the `p/security-audit` and `p/secrets` rulesets and maps hits into the findings shape. |
| `bandit` | Runs bandit over the repository's Python and maps its hits into the findings shape, grouped per test id and carrying bandit's confidence level, Common Weakness Enumeration (CWE) id, and rule documentation link. Gated on Python being one of the detected languages. |
| `betterleaks` | Secret scanning across the available Git history, with raw secret values removed before findings are written |
| `vuln-scan` | High-recall model-backed static source-code candidate scan adapted from Anthropic's defending-code reference harness. |
| `zizmor` | Audits GitHub Actions workflows and enriches tool hits with bundled guidance for expression injection, privileged PR contexts, indirect workflows, credentials, runners, and supply-chain trust. |
| `ingest` | Normalizes an externally-produced security report in an arbitrary format into findings. Runs when `/v1/import` cannot recognise the payload; the raw report is staged at `import/report`. |
| `recon` | Finds the parts of the repository that handle outside input and groups them into focus areas that threat-model carries into later deep-dive audits. |
| `history` | Mines Git history for security fixes that may never have received an advisory. Reuses a prior report only when its analyzed HEAD is still an ancestor, classifies size-capped diff batches, and marks shallow or truncated analysis as partial. Its cumulative fixes feed threat-model and advisory-deep-dive. |
| `threat-model` | Derives the project's security contract from source and docs: components, entry-point trust table, claimed and disclaimed properties, and disposition labels. Loaded by `security-deep-dive` so it does not re-derive boundaries per run. |
| `security-deep-dive` | The model-driven audit. Inventories trust boundaries and sinks, then runs a six-step trace/boundary/validate/prior-art/reach/rate analysis on each. A finding's validation starts with the shortest proof of concept that shows the bug, with any exploit in its own section after it. After threat-model completes, Scrutineer fans configured focus areas out into parallel deep-dive scans. One third of eligible triage runs also receive one [exploratory audit](exploratory-audits.md). |
| `advisory-deep-dive` | Re-audits every past GHSA/CVE advisory against its fix commit for four failure modes: a regression that reopened the original bug, a bypass of the fix, an incomplete fix that left a path open, or the same class of bug in sibling code the patch never touched. Records one verdict per advisory (`fixed`/`bypass`/`variant`/`regressed`) in `advisory_audits`, opens findings for anything that did not hold, and lets a `fixed` verdict back a public fix-audit certificate. A `security-deep-dive` scoped exclusively to the advisory space; `requires` the `advisories` cache and is re-enqueued automatically when a newer upstream release ships (regression watch). |
| `finding-dedup` | Compares open findings in one repository and marks findings that describe the same underlying vulnerability as duplicates. |
| `reachability` | Traces sinks already found in this app's dependencies through the app's own code to see which are reachable from its trust boundaries. |
| `exposure` | For one (finding, dependent) pair, decides whether the dependent's published code actually reaches the upstream library finding. Emits one CSAF 2.0 product_status verdict so scrutineer can record affected vs not_affected and stamp the right VEX justification. |
| `verify` | Re-checks one finding against current HEAD, records an evidenced attack tree and typed attacker prerequisites, runs three isolated attempts, scores five fixed evidence criteria, and records a non-scored bypass assessment for every host-matched design control. Deterministic rules cap severity from reconciled controls, required attacker access, user interaction, outcome determinism, impact and pre-existing capability; unknown inputs mark calibration incomplete without lowering severity. |
| `critic` | Assesses whether a true-positive finding can affect a real release build. Stores an append-only attack-path record with release viability, attacker position, preconditions, impact, likelihood, counterevidence, and facts that would change the result. |
| `revalidate` | Cheap, read-only classifier. Reads a finding's prose plus `git log` over its location and emits `true_positive`/`false_positive`/`already_fixed`/`uncertain`, with an optional adjusted severity. Auto-enqueued for High/Critical findings from `security-deep-dive` and for every imported finding so the human queue is pre-sorted. Every `true_positive` chains automatically to `critic`; High/Critical true positives also chain to `verify`. |
| `breaking-change` | Static breaking-change check: reads the finding's suggested-fix diff and the top dependents list, identifies public API surface changes, and records a verdict (`breaking`/`non_breaking`/`unknown`) with a rationale and the list of affected dependents. Read-only; reasons from the diff and dependent metadata. |
| `release-watch` | After a finding reaches `fixed`, lists the upstream's releases and looks for one that contains `fix_commit` (or whose tag matches `fix_version`). Records the release tag, URL, and timestamp on the finding so the lifecycle visibly ends at a shipped version rather than at the commit landing. The triage skill auto-enqueues this for every `fixed` finding on each repo run. |
| `disclose` | Drafts a GHSA-shaped advisory (title, description, CVSS, CWEs, references) for one finding, plus suggested recipients for it: the file-level owners of the finding's location from CODEOWNERS, or recent non-bot committers when there is none. The description gives a minimal proof of concept first, from the minimized reproducer when there is one, and any exploit in a separate optional section. When the repository or its owner's `.github` repository defines a custom private vulnerability reporting form (`.github/VULNERABILITY_REPORT.yml`), the description answers that form section by section and leaves its checkboxes for the analyst to tick. |
| `minimize` | Shrinks one finding's reproduction to the smallest script and input that still trigger the same failure at the same place in three of three attempts. The result is stored beside the original reproduction, which is never changed; a different bug noticed along the way is reported in a note. |
| `patch` | Proposes a unified diff fixing one finding; a diff that passes the applicability gate is stored on the finding as its suggested fix. |
| `reattack` | Independently tests one immutable gated patch with at least three distinct root-cause variants and a benign control. Same-class, same-sink bypasses are retained and staged for subsequent patch attempts. |
| `fork` | Forks the repository into the configured org, enables private vulnerability reporting on the fork, and files each finding as a draft advisory there. Only useful when `-fork-org` is set. |
| `report-upstream` | Files one finding on the upstream repository through GitHub's private vulnerability reporting, requests the temporary private fork, and pushes the proposed patch to it when available. When the upstream defines a custom report form, the proposed fix goes inside the form's free-text section rather than under its own heading, so the description still answers the form. github.com only. When upstream has no PVR or is hosted elsewhere, the [disclosure-fallback runbook](disclosure-fallback.md) walks through the CNA, SECURITY.md, and registry routes. |
| `public-issue` | Files a low-severity finding as an ordinary public GitHub issue after analyst confirmation. github.com only; refuses High/Critical findings and anything already reported or closed. |

The descriptions above are the first sentence of each skill's frontmatter `description`; the `/skills` page shows the full text.

## Directory layout

    skills/my-skill/
      SKILL.md          required
      schema.json       optional, JSON Schema for the output file
      scripts/          optional, helper programs the body invokes
      ...               anything else the body references

The loader first loads configured local and remote overrides, then fills in every name not overridden from the bundled directory. It walks each directory looking for `SKILL.md` files up to six levels deep and skips `.git`, `node_modules`, `vendor`, `.venv`, and `__pycache__`. Each skill is parsed and upserted into the database keyed by `name`. A content hash over `SKILL.md` and `schema.json` decides whether the row's version is bumped on restart, so editing a skill's body and restarting is enough to roll out a change. The content-addressed identity of the complete embedded bundle also covers auxiliary scripts and references, ensuring an updated binary materialises a new immutable tree when any shipped asset changes.

## Repository modes

Repository modes add focused audits alongside the normal pipeline. Triage
reads `skills/triage/references/modes.md`, checks the source for each listed
repository type, and records matching modes with evidence in its report.
Each mode names ordinary skills, so loading, enqueueing, scope forwarding,
and finding ingestion use the existing paths. Several modes may match a repo.

The `package-manager` mode selects `audit-package-manager` for client,
registry, and package proxy implementations. Its bundled threat model covers
weakness patterns and design properties, with source-and-sink evidence,
negative results, and unresolved assumptions retained beside the findings.
The `web-api` mode selects `audit-web` for implemented web applications and
APIs, including browser applications with first-party API workflows. It also
selects `audit-authz` for implemented access boundaries and `audit-injection`
for request-to-interpreter paths. Framework dependencies, outbound clients and
static documentation alone do not activate it. Multiple modes share one
deduplicated scan set; subproject scans classify only their scope. The audit
distinguishes source-proven vulnerabilities from intended behavior, evidenced
negative results and unresolved browser, server or deployment assumptions. Its
ASVS reference does not imply compliance certification.
The `embedded-iot` mode selects `audit-embedded` for first-party software that
runs on a device, such as firmware, bootloaders, update handlers, provisioning
flows and device-side protocol handlers. It also selects `audit-memory` when
the scoped firmware includes first-party C, C++ or unsafe Rust. Host-side
flashing tools, SDK bindings, emulators, board definitions and hardware
dependencies alone do not activate it. It is separate from the
`embedded-native` mapping of native code inside language packages. Firmware
with an HTTP management interface can activate both this mode and `web-api`,
and the shared audits are still enqueued once. The audit distinguishes
source-proven vulnerabilities from intended behavior and evidenced negative
results. Guarantees that depend on hardware, fuses, secure elements,
manufacturing or deployment are recorded as unresolved assumptions. Its ISVS
reference does not imply certification.
The `build-tooling` mode selects `audit-build-tooling` for first-party build
systems, task runners, compiler or bundler drivers, code generators and
developer tools that read and act on workspace-controlled input. It also
selects `audit-injection` when the tool splices that input into a command line
or interpreter input it builds itself; running a declared command as written
does not. A project that only uses a build tool, ships its own Makefile, CI
configuration or build scripts, or depends on a build library does not activate
it. A package manager that runs lifecycle scripts can activate both this mode
and `package-manager` while the shared audits are still enqueued once. The
audit distinguishes source-proven vulnerabilities from intended behavior and
evidenced negative results. Guarantees that depend on CI runner, cache server
or deployment evidence are recorded as unresolved assumptions. Its SLSA
reference does not imply conformance.
The `file-parser` mode selects `audit-file-parser` for first-party decoders,
parsers, extractors and file processors that interpret input they do not
control. It also selects `audit-memory` when the parser includes first-party C,
C++ or unsafe Rust, `audit-exfil` when the parser itself resolves external
entities, includes or URLs named by the input and `audit-injection` when it
deserializes input into arbitrary types or evaluates it. Extracting archive
entries to disk stays with `audit-file-parser`, except that a package manager
also matching `package-manager` has its package archive extraction audited by
`audit-package-manager`. A project that only calls a parser library on its own
files, depends on a format library or ships sample files does not activate it.
First-party decoders of network protocol messages such as HTTP, DNS or TLS
records also qualify, but checking conformance to the RFC is out of scope. A
web service that parses uploads can activate both this mode and `web-api` while
the shared audits are still enqueued once. The audit distinguishes
source-proven vulnerabilities from intended behavior and evidenced negative
results. Limits set by the deploying application, memory caps and sandboxing
are recorded as unresolved assumptions. Its CWE references do not imply
certification.
The `mobile` mode selects `audit-mobile` for first-party mobile application
shells: Android apps, iOS and iPadOS apps and cross-platform apps such as React
Native, Flutter, Capacitor, Cordova, .NET MAUI or Kotlin Multiplatform with
native shells. It also selects `audit-memory` when the scoped app includes
first-party native C, C++ or unsafe Rust that reads untrusted input. A backend
that only serves a mobile API, a client SDK or library with no app shell,
release or signing tooling, documentation and keywords alone do not activate
it. Neither does an example, sample or demo app that exists to exercise a
library, such as a Flutter plugin's `example/` app. A WebView or JavaScript
bridge does not add `audit-web` because `audit-mobile` covers it. A monorepo that holds an app and its own backend in
the scanned scope can activate both this mode and `web-api` while the shared
audits are still enqueued once. The audit distinguishes source-proven
vulnerabilities from intended behavior and evidenced negative results.
Store, operating system and MDM configuration, device integrity, backend
enforcement outside the checkout and production signing are recorded as
unresolved assumptions. Its MASVS references do not imply compliance.
The `cryptography` mode selects `audit-crypto` for first-party code that
implements a cryptographic primitive, a handshake or secure channel protocol,
an encryption, token or signature format whose algorithms, nonces and key
derivation the project chooses itself, its own signature or certificate chain
verification, or a hybrid of a classical and a post-quantum algorithm. It also
selects `audit-memory` when that code includes first-party C, C++ or unsafe
Rust that reads attacker-supplied keys, ciphertexts or signatures. A project
that opens TLS connections through a library, computes and checks a MAC,
digest or password with library calls, issues random session identifiers,
calls a framework's session helper or a platform keystore wrapper, or depends
on a cryptographic library does not activate it. Package artifact verification
in a package manager is audited by `audit-package-manager`, the firmware
update and boot chain by `audit-embedded` and mobile keystore use by
`audit-mobile`, and a package manager or firmware that implements the
signature verification itself activates this mode as well. A web application
that defines its own token encryption can
activate both this mode and `web-api`. The audit reports mistakes an attacker
can exploit with a classical computer. The on-demand `crypto-inventory` skill
records each use of RSA or an elliptic curve and stores its JSON report on the
scan row with a `status` of `no-cryptography`, `dependency-only`,
`symmetric-only`, `classical-only`, `partial` or `post-quantum`. Key storage, platform
randomness, compiled-code timing and deployed algorithm configuration are
recorded as unresolved assumptions. Its CWE and FIPS references do not imply
validation.
The `unsafe-rust` mode selects `audit-unsafe-rust` whenever first-party Rust
in scope contains unsafe code, whatever kind of software the repository is,
and adds `audit-memory` only when that code shows FFI evidence (`extern`
blocks, `#[no_mangle]` / `#[unsafe(no_mangle)]`, or a `-sys` dependency). Triage finds candidates with a `git grep` for the
`unsafe` keyword in `*.rs` files, excluding `target`, `tests`, `benches`,
`examples`, `vendor` and `third_party` trees (rechecking any crate that lives
under `tests`, `benches` or `examples`), then confirms at least one hit is
real unsafe code rather than a comment, string, test module or lint setting.
Unsafe code only in vendored crates, submodules or out-of-scope subprojects
does not activate it. It can match alongside any other mode, and
`audit-memory` is enqueued at most once.

Add another mode by defining its detection criteria in the triage reference
and bundling its audit skill and threat model.

## Frontmatter

The `SKILL.md` frontmatter follows the [agentskills.io specification](https://agentskills.io/specification). Spec violations (name format, field length) are warnings: the skill loads anyway and the warning is logged. The `scrutineer.*` keys under `metadata` are scrutineer's own and are checked strictly: an unknown key, an unrecognised `output_kind`, or an unsupported `scrutineer.version` is a hard error and stops server startup.

```yaml
---
name: my-skill
description: One paragraph saying what the skill does and when to use it.
license: MIT
compatibility: Tools and network access this skill assumes.
allowed-tools: Read,Write,Bash,WebFetch
metadata:
  scrutineer.version: 1
  scrutineer.output_file: report.json
  scrutineer.output_kind: findings
  scrutineer.max_turns: 30
  scrutineer.model: high
  scrutineer.min_confidence: medium
  scrutineer.report_on: Medium
  scrutineer.fail_on: Critical
  scrutineer.paths:
    - src/**
    - lib/**
  scrutineer.ignore_paths:
    - "**/*.test.*"
---
```

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Skill identifier. Lowercase letters, digits, hyphens. Should match the directory name. |
| `description` | string | Required. Shown on `/skills` and used by claude when deciding whether the skill applies. |
| `license` | string | SPDX identifier. Informational. |
| `compatibility` | string | Free-text note on what the skill needs (binaries on PATH, network access, host APIs). Shown on `/skills`. |
| `allowed-tools` | string | Comma-separated claude-code tool names. Passed through to `claude --allowedTools`. Omit to allow the default set. |
| `metadata.scrutineer.version` | int | Schema version of the `scrutineer.*` keys themselves. This build accepts `1`. |
| `metadata.scrutineer.output_file` | string | Path, relative to the workspace, the skill writes its result to. Almost always `report.json`. |
| `metadata.scrutineer.output_kind` | string | Picks the parser scrutineer runs over `output_file` after the scan. See the table below. |
| `metadata.scrutineer.max_turns` | int | Per-skill cap on `claude --max-turns`. Overrides the global `-max-turns` flag for this skill only. |
| `metadata.scrutineer.model` | string | Model tier (`mid`, `high`, `max`) or model id from the configured list. Omit to use the `high` tier. Ignored with a warning if it is not a known tier or configured model. |
| `metadata.scrutineer.min_confidence` | `low` `medium` `high` | Findings below this confidence are dropped before they reach the database. |
| `metadata.scrutineer.report_on` | `Low` `Medium` `High` `Critical` | Lowest severity that produces a Finding row. Lower-severity hits are recorded on the scan but not surfaced. |
| `metadata.scrutineer.fail_on` | `Low` `Medium` `High` `Critical` | If any finding meets or exceeds this severity, the scan is marked failed. Useful for CI-style gating. |
| `metadata.scrutineer.requires_remote` | bool | When `true`, this skill is skipped on local-directory scans (`file://` repos). Set on skills that need a forge URL or remote-only data such as `advisories`, `exposure`, `fork`, `maintainers`, `metadata`, `packages`, `public-issue`, `report-upstream`. Defaults to `false` so new skills run on both remote and local repositories. |
| `metadata.scrutineer.recurse_submodules` | bool | When `true`, remote scans initialize and update Git submodules recursively at depth 1 before path filtering and skill execution. A submodule that cannot be fetched, or that falls outside the 8-level depth or 256-submodule limits, does not fail the scan; the scan log names it and the reason. Submodules are fetched without the host's git credential helper unless their URL is under a prefix in `submodule_credential_urls` in `scrutineer.yaml`. Local-directory scans use the submodule contents already present and never modify the source directory. |
| `metadata.scrutineer.full_history` | bool | When `true`, remote scans prepare a full-history clone in a separate cache before the skill runs. The scan continues on the shallow clone if deepening fails or if the full-history workspace exceeds the 2 GiB hardening cap under `--hardened` or `--hardened-runtime-only`. Local-directory scans use whatever history the directory has. |
| `metadata.scrutineer.requires_profile` | string | Pins the skill to a single registered runner profile (e.g. `php`). The enqueue API returns `400` when the requested profile mismatches; if the operator does not force a profile, the worker fails the scan when auto-detection resolves to a different one. Must name a profile registered in `internal/worker/profile.go` — `default` and the empty string are not valid here (use the absence of the key for "no constraint"). |
| `metadata.scrutineer.requires` | list of string | Prerequisite skill names. Grouped scans use matching scans in their own group; if none exist for a prerequisite, only queued, running or paused scans elsewhere on the repository block dispatch, and terminal history is ignored. Ungrouped scans use repository-wide history. Within the selected history, a completed scan satisfies the prerequisite; otherwise in-flight scans cause retries, and failed or cancelled attempts cause immediate failure. Retries use exponential backoff (30s doubling to a 5m cap, 20 attempts) and fail when the budget runs out. An unscoped `security-deep-dive` with a matching failed threat-model parent recorded in `fallback_from_scan_id` can proceed past failed prerequisites, but still waits for in-flight prerequisites. Unregistered, disabled or absent prerequisites count as satisfied. |
| `metadata.scrutineer.poc_field` | `validation` `reproducer` | Report field holding reproduction Markdown: each finding's `validation`, or the top-level `reproducer`. When set, that Markdown must put every PoC file in a closed fence named `language filename=relative/path`; a report that does not goes through the report-repair step. Omit for skills whose evidence is not a reproduction. |
| `metadata.scrutineer.paths` | list of string | Shell-glob allow-list (`*`, `?`, `**`) of paths the skill sees inside the workspace `src/`. When set, only matching files are exposed and the builtin skip list is bypassed. |
| `metadata.scrutineer.ignore_paths` | list of string | Shell-glob deny-list applied on top of `paths` (or, by default, the builtin skip list). |

`min_confidence`, `report_on`, and `fail_on` only apply when `output_kind` is `findings`.

## Cost cap

A scan can carry an optional spend cap in USD. Set it in the "Cost cap (USD)"
field next to the Run skill menu on the repository page, or send `max_cost_usd`
in the body of the skill run API calls. Empty or 0 means no cap and a negative
value is refused.

The worker tracks a running cost estimate from the agent's usage events. Once
the estimate reaches the cap it stops the run at the next usage event, then
resumes the saved session for a short finalize turn that asks the agent to
write its report from the work so far. The finalize turn is limited to 3 turns
on the claude and copilot backends and to 10 minutes on every backend. If it is
stopped at 10 minutes, the scan uses the report written before the finalize
turn. The scan finishes as done with a "cost cap" badge, partial coverage and
the reason `cost_cap`. Actual spend can exceed the cap by one call plus the
finalize turn.

The cap does not apply to the codex backend because it emits no usage events,
so a codex scan always runs to completion. The cap only charges the cost the
usage events report, so usage events without a cost count as $0, the cap
cannot stop that scan mid-run and the scan log warns once. A run whose final
result pushes it past the cap is not treated as capped since it already
finished. Retrying a capped scan resumes the saved session with a fresh budget
and keeps the same cap.

Separately, a scan that recorded tokens but still has no cost after its
results, because the backend reported none and no price table could estimate
one, shows its cost as "unpriced" rather than "-".

### Group budget

A group of scans can share one cap. Set the "Group cost cap (USD)" field next
to New scan, Diff rescan or Scan all on the repository page. Every scan in the
group counts against it, including the focus-area and exploratory scans that
join the group later and retries. When the group's estimated spend reaches the
cap, each running scan in it stops like a scan that hit its own cap, finishes
as done with a "cost cap" badge and partial coverage with the reason
`group_cost_cap`. A scan that has its own cap too stops at whichever is reached
first. Queued scans in a group that has already spent its cap are skipped
without running, with the reason in their error. A sibling that spends the
rest of the budget before a scan's first model call still stops it. That
includes a retried or resumed scan, so continuing a capped group needs a new
launch with a new cap.

The spend estimate is kept in memory by the worker process, so it assumes one
worker process per database. A finished scan's cost stays in that estimate
until its final save lands, so a sibling starting in between still counts it.
When the group's budget or spend cannot be read, the queued scan goes back on
the queue and tries again 30 seconds later instead of running without the cap.
Actual spend can exceed the cap by the calls in flight in each running scan
plus their finalize turns.

## Runtime capability preflight

Skills can declare static runtime requirements in frontmatter:

```yaml
metadata:
  scrutineer.requires_commands: [cargo]
  scrutineer.requires_features: [network-egress]
  scrutineer.degraded_mode: true
```

`scrutineer.requires_commands` lists executable names to resolve on `PATH` without running them. `scrutineer.requires_features` lists required runner features. `scrutineer.degraded_mode` defaults to false; enable it only when the skill documents a useful fallback for missing capabilities.

The worker probes once before the first agent run, using the selected image, user, workspace mount, working directory and network policy, but without model credentials or agent state mounts; local runs check the host environment. Fallback and repair runs reuse the result, while a new scan attempt probes again. Skills without requirements skip the probe.

Supported features are `network-egress`, `docker-in-docker`, and `fuse`. `network-egress` means policy permits a proxy path (or local host networking), not verified connectivity, credentials or model availability; allowlists still apply. Current runners report Docker-in-Docker and FUSE as unavailable because their required runtime support is not provisioned. Declarations never grant privileges or relax network policy.

The worker records `ready`, `blocked`, or `degraded` in coverage and `scrutineer.preflight` in both copies of `context.json`. Missing requirements block execution unless degraded mode is enabled; blocked and degraded results cap coverage at partial. A ready result does not mean analysis is complete. Probe errors, cancellation, malformed output and persistence failures always stop execution.

Declare only requirements that apply to every invocation, not repository-specific tools such as `cargo` for all generic `verify` runs.

### Cached live backend preflight

Set `backend_preflight_ttl: 1h` (or `-backend-preflight-ttl=1h`) to check the selected backend with a small live request before running a skill. The default `0` disables this check. Probes consume model tokens; their cost and usage are added once to the scan that runs them, not to scans reusing a successful result.

The probe uses the scan's backend configuration in an empty workspace without repository contents. Failed or timed-out checks stop the skill and cap completeness at partial; `degraded_mode` cannot waive them. Rejected rate limits use the normal account-pause flow, including the reported reset time. Static capability checks still run independently for each scan attempt.

Only successful probes are cached. The worker re-probes when the TTL expires, the backend configuration/model/toolset changes, or the server restarts. Concurrent scans already waiting on a probe share its result, but failures do not prevent the next scan from trying again. Host authentication changes not visible in configuration files or environment are detected after TTL expiry.

Coverage and `scrutineer.preflight` in `context.json` show the static and backend results. Probe receipts retain the link to the scan's immutable recipe without storing credentials or raw backend output.

## Path filtering

Before each scan, scrutineer prunes `workRoot/src/` so the skill only sees the files it cares about. The default filter drops lockfiles, minified bundles, build outputs, and generated trees:

```
**/pnpm-lock.yaml, **/package-lock.json, **/yarn.lock, **/Cargo.lock,
**/go.sum, **/Gemfile.lock, **/poetry.lock, **/composer.lock,
**/*.min.js, **/*.min.css,
**/dist/**, **/node_modules/**,
**/generated/**, **/__generated__/**
```

Declaring `scrutineer.paths` replaces this skip list entirely: the skill sees only files matching one of its patterns. `scrutineer.ignore_paths` always layers on top. `.git/` is always preserved so git-aware skills can read history. Skills that walk external APIs and never touch the clone can leave both keys unset. The scan log reports `N file(s) excluded by path filters` whenever the filter trims at least one file.

## Output kinds

`scrutineer.output_kind` picks how scrutineer interprets `report.json` after the run.

| Kind | Stored as |
|---|---|
| `freeform` or empty | Raw text on the scan row. No further parsing. |
| `reflection` | Validated operational notes merged into `Repository.ThreatModel.reflection_notes`, with host-stamped triage, reflection scan, and source commit provenance. Reserved for the `reflect` skill. |
| `findings` | Parsed into Finding rows with fingerprint dedupe against prior scans. An optional per-finding `dup_check` sentence (the agent's reasoning on why it is distinct from siblings filed under the same `scan_group`) is carried through for the dedup judge. An optional per-finding `summary` paragraph, which only the `security-deep-dive` schema accepts, is stored and shown under the title on the finding page. |
| `repo_metadata` | Repository row fields (description, languages, license, stars, archived). |
| `repo_overview` | Brief summary stored for other skills to read. |
| `packages` | Package rows. |
| `advisories` | Advisory rows. |
| `advisory_audit` | Findings (as `findings` above) plus one `advisory_audits` verdict per advisory, mapping each verdict's report-local finding ids to the persisted rows. |
| `dependencies` | Dependency rows. |
| `finding_dedup` | Duplicate decisions applied to existing Finding rows through status history and notes. A duplicate named by `better_evidence_id` also lends its report prose (title, trace, validation, prior art and similar, never the location) to a still-early canonical, with field history and a note. |
| `maintainers` | Maintainer rows. |
| `subprojects` | Subproject rows for monorepo scoping. |
| `posture` | Posture tier and check results on the Repository row. |
| `compliance` | One `compliance_controls` row per OpenSSF Baseline control, replacing the repository's previous set, plus `baseline_level` on the Repository row. |
| `verify` | Verification result and miss-count update on one Finding. Reconciled controls and evidence-backed attacker prerequisites apply deterministic Low, Medium or High severity caps; unknown inputs only mark calibration incomplete. |
| `critic` | Append-only attack-path assessment on one Finding. The latest `production_viability` is cached on the finding for filtering and external-reporting gates; moved or missing source must be `CONDITIONAL_VIABLE`. |
| `revalidate` | Cheap classifier verdict (`true_positive`/`false_positive`/`already_fixed`/`uncertain`) appended as a Note on one Finding. `true_positive` transitions a `new` finding to `enriched`; an optional `adjusted_severity` overwrites the finding's severity with the change recorded in FindingHistory. |
| `breaking_change` | `breaking_change` verdict and `breaking_change_rationale` prose on one Finding, with the verdict change recorded in FindingHistory. |
| `patch` | Suggested-fix diff and base commit on one Finding. |
| `reattack` | Immutable root-cause re-attack result for one numbered remediation attempt. Only three valid generated variants blocked plus a passing benign control derives `verified_secure`; bypasses and incomplete runs fail closed. |
| `mitigation` | Mitigation prose and optional semgrep rule on one Finding (`mitigation`, `mitigation_semgrep` columns), with the change recorded in FindingHistory. |
| `minimize` | Reduced reproduction on one Finding (`minimized_reproducer` column) when the status is `minimized`, all three attempts reproduced and the reduced run's failure class and crash site match the original's, with the change recorded in FindingHistory, plus a Note for every run in the same transaction. A `minimized` report with fewer than three attempts is rejected; one whose failure differs is reported in the Note as a possible separate bug. The finding's `validation` and captured PoC are never changed. |
| `release_watch` | `release_tag`, `release_url`, `released_at` on one Finding (with history rows), plus a `FindingReference` tagged `upstream-release`. |
| `threat_model` | Raw on the scan row; rendered on the repository's Threat Model tab. |
| `exposure` | One CSAF product_status verdict upserted into a `finding_dependents` row keyed by `(finding_id, dependent_id)`. |
| `report_style` | Raw on the scan row. A report with `transient: true` fails the scan. |

If you need an output shape that is not in this list, see "When you need Go changes" in [development.md](development.md). For most custom skills `freeform` (store the JSON as-is, render it on the scan's Data tab) or `findings` (surface as triaged vulnerabilities) is enough.

## The workspace at runtime

When a scan starts, the worker creates `./data/work/scan-{id}/` with:

    ./src/                       working copy of the target repository at the requested ref
    ./context.json               who you are scanning and how to call scrutineer back
    ./.claude/skills/{name}/     this skill's SKILL.md, schema.json, and any aux files
    ./schema.json                copy of the skill's schema for the model to read
    ./scripts/                   copy of the skill's scripts/, so `bash scripts/foo.sh` resolves from cwd
    ./report.json                the skill writes its output here
    ./poc/<finding-id>/           reproduction files written and run by the skill

`./src/` is copied from a per-URL persistent clone under `./data/work/repo-cache/<sha256(url)>/src/` so the second scan of the same repository only fetches the delta. The cache is shallow by default and is deepened on demand when the code browser needs to resolve a historical commit for `/repositories/{id}/blob/{commit}/{path}`. Local (`file://`) repositories skip the cache: `./src/` is a copy of the working tree, and the code browser reads committed content from the local checkout's own history, so edits that were not committed at scan time are not shown there.

The worker then runs `claude -p "Use the {name} skill in this workspace"` with the working directory set to the workspace root. It retains the first successful capture of `./poc/<finding-id>/` with each finding, using the report-local ID such as `F001`. Include source, crafted inputs, a `run.sh` accepting the target checkout or executable path, and a `README.md` with prerequisites and expected output. Finish and run the reproduction before publishing the finding, then leave its files unchanged. Captures allow 64 regular files, 1 MiB per file and 2 MiB total; links and unsafe paths are refused. A failed capture produces a warning without discarding the finding or report. Other workspace files are discarded during cleanup. Write intermediate files under `./` rather than `/tmp`; concurrent scans share `/tmp` in the container runner.

Finding-scoped `verify` and `minimize` runs receive the captured files in `./poc/` beside their fresh `./src/` checkout. `./poc-manifest.json` records the source scan, commit and file checksums. Captures remain until the finding is deleted and are included in database backups; verification and disclosure bundles use validation text when no capture exists.

Each finding's `validation` and a verification or minimize report's `reproducer` may contain at most 64 code fences in total, including named files, output and source excerpts. This is separate from the 64-file capture limit: 62 file fences plus two output fences fit, while 63 file fences plus two output fences exceed the limit.

## context.json

```json
{
  "repository": {
    "url": "https://github.com/owner/repo",
    "html_url": "https://github.com/owner/repo",
    "name": "repo",
    "full_name": "owner/repo",
    "default_branch": "main"
  },
  "commit": "abc123",
  "packages": [
    {"name": "repo", "ecosystem": "npm", "purl": "pkg:npm/repo@1.0.0"}
  ],
  "scrutineer": {
    "api_base": "http://host.docker.internal:8080/api",
    "scan_id": 42,
    "token": "per-scan bearer, 32 random hex bytes",
    "repository_id": 7,
    "skill_id": 3,
    "finding_id": 19,
    "verification_feedback": "The previous attempt ran a standalone script; check that the reproduction reaches the first-party parser.",
    "dependent_id": 11,
    "scan_ref": "release/2.x",
    "scan_subpath": "packages/core",
    "scan_group": "6b1f…",
    "exploration": {
      "mode": "random-dig",
      "path": "packages/core/parser"
    },
    "focus_area": {
      "name": "parser",
      "paths": ["src/parse/**"],
      "surface": "accepts arbitrary bytes"
    },
    "rescan": {
      "mode": "diff",
      "base_scan_id": 41,
      "base_commit": "1111111",
      "head_commit": "abc123",
      "diff_file": "diff.patch",
      "changed_files_file": "changed_files.json",
      "threat_model_scan_id": 40,
      "old_threat_model_file": "old_threat_model.json",
      "coverage_metadata_key": "coverage"
    },
    "fork_org": "your-security-forks",
    "metadata_dir": ".scrutineer/",
    "recon": {
      "focus_areas": [{"name": "parser", "paths": ["src/parse/**"], "surface": "accepts arbitrary bytes"}],
      "notes": ["examples excluded"]
    },
    "scan_config": {
      "focus_areas": [{"name": "parser", "paths": ["src/parse/**"], "surface": "accepts arbitrary bytes"}],
      "known_bugs": ["GHSA-xxxx-yyyy"],
      "attack_surface": "stdin is attacker controlled",
      "skip": ["tests/**"]
    }
  }
}
```

`finding_id` is always present for finding-scoped skills (`verify`, `critic`, `revalidate`, `breaking-change`, `disclose`, `patch`, `reattack`, `mitigate`, `minimize`, `public-issue`, `release-watch`, `exposure`, `variants`), and is optional for `forensics` when an operator launches it from a finding rather than from a repository. `dependent_id` is only set on `exposure` runs and points to the dependent whose code is under audit; `./src` is then a copy of that dependent's clone, not of the finding's repository. `scan_ref` is empty when the scan is on the default branch, except that a `reattack` scan pins it to the immutable patch attempt's base commit. `scan_subpath` is set when the operator scoped the scan to a monorepo sub-folder; finding-producing and code-analysis skills honour it by scoping their reads and reported locations to that sub-folder, while repo-wide projection skills — those whose output populates repository-level rows (`subprojects`, `dependencies`, `maintainers`, `packages`, `advisories`, `metadata`, `repo-overview`, `posture`, `compliance`) — ignore it and always describe the whole repository. `scan_group` is set when the scan is one of a parallel batch (Scan-all-subprojects, a single New-scan run, or a Diff rescan group); an audit skill passes it to `/repositories/{id}/findings?scan_group=...` to read what its siblings have already filed before reporting its own, and is absent otherwise. `focus_area` is present only on a fan-out audit scan; its paths and surface are the audit's scope. The full repository stays in `./src` so the code builds and callers can be traced, but files outside the area are read only for that context and no coverage is claimed beyond it. `rescan` is present only for diff rescans; the worker stages `diff.patch`, `changed_files.json`, and, when available, `old_threat_model.json` in the workspace root. When `coverage_metadata_key` is present, the skill may put a claim under that top-level report key with `receipts`, `surfaces`, `open_questions`, and `dropped_findings`; the worker validates those fields as untrusted input and reconciles receipts against its staged changed-file scope, while scan modes, included paths, fallback state, threat-model state, and completeness remain worker-owned. `fork_org` is absent unless `-fork-org` is configured. `metadata_dir` is the directory inside a staging repo where scrutineer keeps its per-project metadata (`.scrutineer/` by default); operators with a different consortium-flavoured convention set `metadata_dir` in scrutineer.yaml. `recon` is present for `threat-model` when a valid recon report with the same ref and subpath completed; a scan-group sibling is preferred when available. Threat-model carries its focus areas into a complete scan-config proposal. `scan_config` is present only when an analyst saved repository guidance; `skip` patterns are already removed from `./src`, and audit skills use its focus areas, known bugs, and attack-surface statement as review context. `packages` is a convenience copy of the package rows when the `packages` skill has already run; otherwise it is omitted.

For finding-scoped `verify` runs, `scrutineer.verification_feedback` contains optional operator guidance supplied on the finding page (at most 4000 UTF-8 bytes). It is omitted when empty and for other skills. The worker stages the per-scan snapshot, not mutable finding notes. Verification must investigate the feedback using current evidence without weakening its existing preflight or scoring rules. Reruns create fresh scans and preserve earlier verification history; retrying a scan retains its feedback, while a new finding-page run uses only the feedback submitted for that run.

`exploration` is present only on exploratory audits. `mode` is `random-dig` or `adversarial-sweep`, and `path` is the selected repository-relative source directory (`.` for root-level random source). It is mutually exclusive with `focus_area`, `rescan`, `recon`, and `scan_config`; the sample above illustrates optional keys, not a combination emitted for one scan. Both modes retain path exclusions and restrict the callback token to validating their own report. Random digs receive no model-derived guidance. Adversarial sweeps receive the threat model so they can identify and challenge the exclusion attached to the selected directory. Both require container execution and the matching instruction pack under the deep-dive skill's `references/` directory; host execution via `--no-container` or `host_skills` is unsupported.

For finding-scoped `revalidate` and diff-mode `security-deep-dive`, `scrutineer.analyst_feedback` carries at most 20 latest false-positive decisions on still-rejected findings in the same repository and relevant files. Revalidate matches the finding's repository-relative file; diff audits match changed paths and old rename paths. Each entry includes `review_id`, `finding_id`, `fingerprint`, `source_scan_id`, `source_commit`, `path`, optional `cwe`, `reason`, optional `reviewer`, and `created_at`. Reasons are limited to 4096 characters in context; reviewer labels to 256. Legacy reviews without source snapshots, superseded reviews, unrelated paths, reopened findings, full audits and exploratory audits do not contribute. Skills must independently cite current-code evidence before applying an old reason; feedback never suppresses findings by itself. The host alone may promote a decision into the threat model after repeated independent confirmations from revalidate and diff-mode deep dives, at least one of them from revalidate (see `finding_reviews` in the database docs). A deep dive confirms a decision only through the structured `analyst_feedback_ids` of a `ruled_out` entry that has a sink in the decision's file.

## schema.json

If a `schema.json` sits next to `SKILL.md`, scrutineer stages it into the workspace so the model can read the expected output shape, and after the run validates `report.json` against it with a draft 2020-12 validator. When validation fails and the Claude session is still available, scrutineer resumes that session once with the validator output and asks it to rewrite `report.json` before parsing. If the repaired report still fails validation, the mismatch is logged to the scan transcript and the parser still runs by default, so a stricter schema does not break ingestion. Start scrutineer with `-schema-strict` (or `schema_strict: true` in the config file) to turn the remaining warning into a scan failure with the validator output in `Scan.Error`; useful while iterating on a skill locally.

Bundled skills with typed output kinds carry a schema; skills with `output_kind: freeform` generally do not.

## Calling scrutineer from a skill

`context.json` carries `scrutineer.api_base` (the runtime's host endpoint in container mode, the loopback listen address for a skill running on the host under `--no-container` or `host_skills`) and a per-scan bearer `scrutineer.token`. With those a skill can read prior scan results for the same repository, enqueue further scans, fetch maintainers, packages, advisories, dependents, and findings, and write notes back to findings. A finding-scoped skill can also update mutable fields on the finding named by `finding_id`. The full surface is documented in [openapi.yaml](../openapi.yaml) at the repository root. The `triage` skill is the reference example for enqueueing; `disclose` and `patch` are the reference examples for finding writes.

The token is scoped to the scan's own repository: a skill cannot read or write rows belonging to other repositories. Direct field updates are narrower and require the scan's `finding_id` to match the target finding. Notes, communications, references, and labels retain repository scope so repository-wide skills can manage associated context across findings.

## Loading skills

Skills are loaded at startup from any combination of:

- `-skills <dir>` (repeatable) for local directories,
- `-skills-repo <owner/repo[@ref]>` (or full `https://host/path[@ref]`) to clone a git repository of skills on startup; an `@ref` suffix pins a branch, tag or commit, and the resolved SHA is stamped onto every scan. For a private repository, set `skills_repo_token` in `scrutineer.yaml`; Scrutineer supplies it through `GIT_ASKPASS`, never the repository URL or Git argv. URLs containing userinfo are rejected. The token has no command-line flag because flags are visible in process listings. Keep the config file owner-readable only. The ref must be a single segment (`main`, `v1.0`, or a SHA; not `refs/heads/main`),
- the `/skills` page in the UI to create or edit a skill in the browser.

A skill loaded from disk replaces any UI-edited skill of the same name on the next restart. Disable a skill on `/skills` to keep it in the database but reject any attempt to run it.
