# Candidate Experiments

A candidate experiment runs a second copy of a sampled production scan with a different model, effort or SKILL.md body, so an operator can see what a configuration change would find before adopting it. The second copy is a candidate scan. It runs against the same commit and scope as the production scan it trials, which is its baseline, and it never writes findings or starts follow-up work. The one repository column it changes is `disk_bytes`, because the worker remeasures the clone cache after every remote scan, candidates included. Nothing changes while `candidate_experiments` is empty, which is the default.

## Configuration

Experiments live only in the config file. Nothing a scan, a skill file, a repository or the UI says can create, select or change one.

```yaml
candidate_experiments:
  deep-dive-opus:
    skill: security-deep-dive
    sample_one_in: 10
    model: claude-opus-5
    effort: max
    max_cost_usd: 20
    prompt_file: /etc/scrutineer/deep-dive-candidate.md
```

The name follows the same rule as a `scan_egress_policies` name: 1 to 64 lowercase letters, digits, `.`, `_` or `-`, starting with a letter or digit. The keys are:

| Key | Meaning |
|-----|---------|
| `skill` | Required. The skill whose production scans are sampled. It must be an active skill with `output_kind: findings`. |
| `sample_one_in` | Required, at least 1. Roughly one eligible baseline in this many gets a candidate. `1` trials every eligible baseline. |
| `model` | A concrete model id from the `models:` pick list. Tier names (`mid`, `high`, `max`) are refused because they do not name one model. Empty runs the baseline's recorded model. |
| `effort` | `low`, `medium`, `high`, `xhigh` or `max`. Empty uses the runtime default effort from Settings, not the baseline's. |
| `max_cost_usd` | Per-candidate spend cap. `0` means no cap. |
| `prompt_file` | Absolute path to a replacement SKILL.md body, at most 256 KiB. The file may not start with `---`, because frontmatter would let it change `allowed-tools`, `output_kind` or the schema, which stay those of the Skill row. A blank file is refused. |

At least one of `model`, `effort` and `prompt_file` must be set. There is no `backend`, `profile`, egress, credential or permission key. The backend is process-wide, so a candidate always runs on the same `-backend` as production, and a `backend:` key in an entry is ignored like any other unknown key. The runner profile and the egress policy are copied from the baseline row.

Shape errors fail config loading and name the key, for example `candidate_experiments.deep-dive-opus.sample_one_in`. Startup then checks each entry against the loaded skills, the model pick list and the runner, and every failure there is fatal too. Experiments are read once at startup, so editing one needs a restart.

## Container runner only

An experiment is refused at startup when its skill would run on the host, through `--no-container` or a `host_skills` entry naming the skill. A host agent can read the operator token from the data directory and reach `/api/v1` with it, which would step around the candidate token policy below. This is the same rule exploratory audits follow.

## Which scans get a candidate

When a production scan finalizes, each experiment for its skill rolls once on a stable hash of the experiment name and the baseline scan id. Restarting the server or redelivering the completion hook therefore rolls the same result, and a partial unique index on `(candidate_of_scan_id, candidate_experiment)` keeps a second root candidate from being created for the same pair. A retried baseline is a new scan row with a new id, so it rolls again.

A baseline is eligible only when all of these hold. It finished `done`, without hitting the cost cap or the max-turns cap. It is a skill scan that is not finding-scoped, not a fix validation, not an exposure scan, not an exploratory audit and not an import. It ran in full mode rather than as a diff rescan. Its recorded commit is a full 40-character SHA. Its repository is a remote one, because a local repository's checkout ignores the requested ref. An experiment whose model and effort resolve to the baseline's and that has no `prompt_file` would rerun the same configuration, so it is skipped.

The candidate is pinned to what the baseline ran on: its ref is the baseline's commit, and it copies the sub_path, scope mode, focus area, runner profile and egress policy. A hard-scoped candidate that hits a dependency-resolution failure keeps that scope and its first run's result, where a production scan would widen to the whole repository and run again. It runs in full mode, with no scan group, triage, finding or fix-validation link, so it has no siblings and no prerequisites to wait for. If the checkout resolves to another commit, the candidate fails with `candidate commit drift` rather than running on the wrong source. A clone failure, including a forge that will not serve that commit, fails the candidate with the clone error and leaves the repository's `clone_error` alone.

## What a candidate can do

The candidate's report is its only output. Its findings are parsed and counted the same way a production scan's are, and the count shows on the scan list, but none of them becomes a finding row, so the scan page lists none and the report is the only place they exist. Findings the agent streams to `POST /repositories/{id}/findings` go through the same validation as production, so a stub still gets a 400 and a valid finding gets a 201, but nothing is written. No observation, history entry, missed count, PoC capture or feedback confirmation is recorded, and the repository's ecosystems cache is not refreshed. The `OnScanFinalized`, `OnScanGroupSettled` and `OnScanFailed` hooks do not fire for a candidate, so no threat-model update, focus-area deep dive, deduplication pass, advisory audit, reflection or other follow-up job starts from it, and a candidate never samples another candidate. A skill whose output kind is not `findings` fails the candidate instead of writing packages, a threat model or anything else.

The scan's recipe carries a `candidate` block with the experiment name, the baseline id, the experiment fingerprint and the prompt digest, so a candidate's recipe digest always differs from its baseline's. `staged_threat_model_sha256` records the digest of the threat model staged into the workspace, for production scans as well as candidates, so the two runs' inputs can be compared. It stays empty when nothing was staged, which is always the case under a sub_path. A candidate whose staged digest differs from its baseline's, because a threat-model scan or a feedback promotion changed the repository's model while it was queued, fails with `candidate threat model drift` before the agent starts.

## The candidate's API token

A candidate's callback token reaches a fixed allowlist of `/api` routes: validating its own report, the streamed-findings POST above, reads of repository context (the repository, its packages, advisories, dependents, maintainers, dependencies, alternatives, raw ecosystems data, dependency findings, skills and CNAs), and the scan and finding lists narrowed below (`GET /repositories/{id}/scans`, `GET /scans/{id}` and `GET /repositories/{id}/findings`). Everything else gets a 403 reading `candidate scans may only read repository context and validate their own report`, including the `/findings/{id}` reads and every finding write, repository updates, expected findings and both skill-run routes. A route added to the API later stays closed to candidates until it is listed.

The scans and findings reads are narrowed to an as-of view: non-candidate scans with an id lower than the baseline's, minus scans of the candidate's own skill, and the findings those scans produced. That keeps the threat model and the other context scans the baseline could read, and hides the baseline itself and every earlier answer to the question being trialled. It is an approximation. An older scan that finished while the baseline was running is visible to the candidate although the baseline may not have seen it, and the canonical rows of other skills can have changed since.

Every other scan token never sees a candidate: `GET /repositories/{id}/scans` omits them and `GET /scans/{id}` returns 404 for one. The operator's scans export (`GET /api/v1/scans`) and the Scans page do list candidates, marked by `candidate_of_scan_id` and a Candidate badge. In-flight candidates do not count towards the agent API's open-scan cap, do not make a skill-run request return 409, and do not hold back the scheduler or a scan-all. A candidate is never picked as a diff baseline and never satisfies or blocks a prerequisite. It never counts as a repository's latest scan either, which covers the repository page and its Scans tab, the repository list's last scan and status columns, their sorts and branch badges, the priorities page, the `last_scan` of the repositories export and the deep dive the repository report (`report.md`) is built from. Neither enqueueing nor finishing one bumps the repository's `updated_at`, so it does not move the repository up the list.

## Retries, cancellation and the queue

A failed candidate can be retried from its scan page, and the retry is a candidate of the same baseline whatever the request carries. The retry is refused with a 422 when the experiment was removed or its configuration changed since the candidate was enqueued. Bulk retry of failed scans skips candidates.

Queued candidates whose experiment was removed or changed are cancelled at dispatch with `cancelled: candidate experiment removed or changed`, which covers rows resumed from a pause or re-queued after an account error.

Candidates share the queue, the concurrency budget and the model account with production scans. An account-level error raised by a candidate pauses every queued scan, as it would for a production scan. Candidate spend is real spend, so it counts in the repository's cost total, the usage page and reporting.

## Limits

The model proxy (`-model-proxy`) forwards the Messages request body as the agent CLI sends it and does not pin the model on the wire. The model a candidate ran on is the one its CLI was launched with, as recorded on the scan row.

Diff rescans are never sampled, and the scheduler's runs are diff rescans, so experiments mostly see full scans that an operator or triage launched. A prompt variant can only be trialled. Adopting one means editing the skill.
