# Database schema

SQLite with WAL mode is the default. PostgreSQL is also supported. GORM handles migrations on startup, and the queue table (`goqite`) uses an embedded schema for the selected backend.

For a new PostgreSQL instance (13 or later), create an empty database, give Scrutineer's role `USAGE` and `CREATE` on its `public` schema, and add its connection details to `scrutineer.yaml`:

```yaml
database:
  driver: postgres
  dsn: postgres://scrutineer:password@localhost:5432/scrutineer?sslmode=require
```

Start Scrutineer with `scrutineer -config scrutineer.yaml`. The database stores application records and queued jobs; the local data directory still stores scan workspaces and caches. Changing the connection does not copy records from an existing SQLite database.

For local development, run the database example from the repository root:

```sh
docker compose -f docker/postgresdb/docker-compose.yaml up -d
```

Its default connection is `postgres://scrutineer:scrutineer@127.0.0.1:5432/scrutineer?sslmode=disable`. The example binds to loopback and stores database files in a named volume. If you set `POSTGRES_PASSWORD`, use that password in the connection string too.

PostgreSQL backups use `pg_dump` and `pg_restore`, or your provider's backup service. The `scrutineer backup` and `restore` commands support SQLite; see [backup.md](backup.md) for those instructions.

## Moving an existing SQLite instance to PostgreSQL

Use the same Scrutineer revision for the SQLite instance and the migrator. Finish or cancel queued and running scans, drain the job queue, then stop Scrutineer. Keep both the source and destination instances stopped until the copy finishes. Create an empty PostgreSQL database owned by the account in the connection string and add it to `scrutineer.yaml` as `database.dsn`, leaving `database.driver` unset for now. Then run this command from the repository root:

```sh
go run ./scripts/migrate-sqlite-to-postgres -config scrutineer.yaml
```

The source is `scrutineer.db` in the config's data directory unless you pass `-sqlite`. The command refuses to start while something answers on the config's `addr`.

The tool copies a temporary SQLite snapshot without running SQLite schema migrations, leaving the source data and schema unchanged. Missing tables or columns cause an error asking you to upgrade the SQLite instance first. Allow temporary disk space roughly equal to the SQLite database size; set `TMPDIR` to choose another disk. Rows are streamed in batches of 200, including scan history, findings, chat, and association tables. Text containing NUL bytes or invalid UTF-8 is cleaned for PostgreSQL, with affected row counts in the output. Binary uploads are copied unchanged.

The destination must contain no application data. Schema creation, including PostgreSQL's schema-version setting, is allowed. The copy runs in one transaction, validates foreign keys, and advances ID sequences before committing. It requires table ownership rather than superuser access. A failed copy rolls back imported rows; fix the reported problem and rerun the command against the empty destination. Unknown source tables or columns cause an error so records are not silently omitted. Queued jobs are not copied.

After a successful copy, set `database.driver` to `postgres` and restart Scrutineer. Keep the existing data directory for scan workspaces and caches, and retain the SQLite database as a backup. Check repository pages, scan history, and findings before resuming scans.

## repositories

The central entity. One row per git URL.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| url | text, unique | The git clone URL (`https://...`) or, for a local-directory scan, `file://<abs-path>`. |
| name | text | Short display name derived from the URL. |
| full_name | text | Owner/repo from ecosyste.ms (e.g. `splitrb/split`). |
| owner | text | Repository owner from ecosyste.ms. |
| description | text | From the metadata skill. |
| default_branch | text | e.g. `main`. |
| languages | text | Primary language. |
| license | text | SPDX identifier, e.g. `mit`. |
| stars | integer | Stargazers count. |
| forks | integer | Fork count. |
| archived | boolean | Whether the repo is archived on the forge. |
| pushed_at | datetime | Last push timestamp. |
| html_url | text | Browser URL. Used for source links. |
| icon_url | text | Avatar/icon URL. |
| metadata | text | Full ecosyste.ms JSON response. Queryable with `json_extract`. |
| fetched_at | datetime | When the metadata skill last ran. |
| ecosystems_repo_data | text | Cached raw `repos.ecosyste.ms` lookup payload, pre-fetched server-side. |
| ecosystems_repo_fetched_at | datetime | When `ecosystems_repo_data` was last refreshed. TTL 30 days. |
| ecosystems_packages_data | text | Cached raw `packages.ecosyste.ms` lookup payload. |
| ecosystems_packages_fetched_at | datetime | When `ecosystems_packages_data` was last refreshed. TTL 30 days. |
| ecosystems_advisories_data | text | Cached `advisories.ecosyste.ms` payload, paginated and concatenated. |
| ecosystems_advisories_fetched_at | datetime | When `ecosystems_advisories_data` was last refreshed. TTL 24 hours. |
| ecosystems_commits_data | text | Cached raw `commits.ecosyste.ms` lookup payload. |
| ecosystems_commits_fetched_at | datetime | When `ecosystems_commits_data` was last refreshed. TTL 7 days. |
| ecosystems_issues_data | text | Cached raw `issues.ecosyste.ms` lookup payload. |
| ecosystems_issues_fetched_at | datetime | When `ecosystems_issues_data` was last refreshed. TTL 7 days. |
| ecosystems_dependents_data | text | Cached dependents, chained off the packages lookup (per-package top dependents, capped). |
| ecosystems_dependents_fetched_at | datetime | When `ecosystems_dependents_data` was last refreshed. TTL 30 days. |
| disclosure_channel | text | Preferred reporting vector (email, GHSA URL, registry owner handle, SECURITY.md URL). Written by `maintainers`/`cna-match`, or by the interchange import sync from a peer's `route` record when this instance has none of its own, or when the value stored is that same feed's own unstamped hint and the peer has corrected it (suffixed with the peer feed so the provenance is visible, the way `cna-match` appends the CNA name); analyst-editable. |
| disclosure_channel_at | datetime | When `disclosure_channel` last changed, and the `verified_at` of the interchange `route` record. Only moves on a real change, so an unchanged `maintainers` re-run does not republish the record. Null for channels written before this column existed, which keeps them off the feed rather than stamping an invented timestamp. |
| federation_opt_out_at | datetime | Non-null means the maintainer asked federated instances neither to scan this repository nor to contact them. Blocks every scan enqueue, refuses the job at worker dispatch and on the resume paths, stops the scheduler before it makes any network call (no upstream mirror push, no remote HEAD lookup), withdraws the repository from the `route` and `certificate` feed records, and publishes an `optout` record on the public feed. Recording it also cancels the repository's queued, running and paused scans. Set from the repo page or by an `optout` record imported from a peer feed. |
| federation_opt_out_reason | text | Optional reason the maintainer gave; it travels with the `optout` record. |
| posture | text | Disclosure-readiness tier from the `posture` skill: `ready`, `partial`, `unprepared`. |
| posture_summary | text | One-line explanation that goes with `posture`. |
| baseline_level | integer | Highest OpenSSF Baseline level (1-3) whose applicable controls all passed on the latest `compliance` run, every lower level included. 0 when none did or when the skill has not run. Derived from `compliance_controls` at write time. |
| health | text | Evidence-based maintenance classification: `active`, `stale`, `abandoned`, or `zombie`. Empty until metadata or maintainer evidence is available. A repository whose newest package release is more than eighteen months old is held at `stale`. |
| fork | text | `owner/name` of the staging fork inside `-fork-org`. Written by the `fork` skill. |
| clone_error | text | Last clone/fetch failure message; non-empty means the repo is currently unreachable. Not set when the remote answers but lacks the scan's ref (an unpushed commit, a deleted branch): that scan fails instead. Cleared on next successful clone. |
| disk_bytes | integer | Cached on-disk size of the persistent clone cache, so the repo list renders the disk badge from a column instead of walking each repo's cache per row. Refreshed by the worker after each scan and backfilled once at startup; 0 for local repos and remote repos not scanned since the column was added. |
| threat_model | text | Operator's working-copy threat-model JSON. When set, the worker writes it to `./threat_model.json` in every skill workspace and `security-deep-dive` loads it instead of fetching the latest `threat-model` scan. Edited via the threat-model workbench tab. Empty = no override. Saves from the workbench and updates from a threat-model scan are rejected when an `entry_points` row has `attacker_controllable: "conditional"` without a non-empty `condition`. A model already stored is left as is until it is next saved. |
| scan_config | text | Analyst-authored YAML with `focus_areas`, `known_bugs`, `attack_surface`, and `skip` patterns. Validated by the repository editor, staged as `scrutineer.scan_config` in every skill workspace, and its `skip` patterns layer onto each skill's path-filter deny list. Empty = no repository-specific guidance. |
| scan_schedule | text | Recurring-scan schedule: `daily`, `weekly`, or a cron expression. Empty inherits the global `scan_schedule` setting; `off` disables scheduling even when a global default is set. The global setting does not apply to `dependency` repositories. |
| origin | text | How the repository was added: `user` for a person (add form, bulk add, org import, audit, import) or `dependency` when SBOM resolution added it without queueing a scan. Adding the URL by hand or using the New scan or Scan all button on its page upgrades `dependency` to `user`. Running a single skill does not. A promoted repository with no scans is triaged. Defaults to `user`. |
| upstream_url | text | Upstream this repository is a pushed staging copy of (no forge fork relationship). When set, the scheduler force-syncs the repository from it (a mirror push that overwrites local-only commits) before the new-commit check. Empty for ordinary repos. |
| next_scheduled_scan_at | datetime | Scheduler bookkeeping: when the next scheduled run is due. Null means "recompute on the next tick"; schedule edits reset it instead of computing inline. |
| created_at | datetime | |
| updated_at | datetime | Indexed for the repository list's default newest-first order. |

## audit_events

Append-only audit trail for scan lifecycle, scan-control actions, finding mutations, disclosure actions and operator-initiated repository creation/deletion. It coexists with `finding_histories`, which remains the specialised per-field change history for findings. `payload` is JSON stored portably as text.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| kind | text | Event name: `scan.started`, `scan.finished`, `scan.failed`, `scan.cancelled`, `scan.paused`, `scan.retry_requested`, `scan.retry_enqueue_failed`, `scan.resume_requested`, `scan.resume_enqueue_failed`, `scan.cancel_requested`, `finding.status_changed`, `finding.severity_changed`, `finding.labels_changed`, `disclosure.requested`, `disclosure.vince_submitted`, `disclosure.akrites_submitted`, `disclosure.pvr_submitted`, `disclosure.draft_updated`, `disclosure.communication_recorded`, `disclosure.channel_changed`, `repo.created`, or `repo.deleted`. Indexed with `created_at` for chronological dashboards. |
| subject_type | text | Polymorphic subject type: `scan`, `finding`, or `repository`. Part of the timeline index with `subject_id`. |
| subject_id | integer | ID of the subject row, for example `scans.id`, `findings.id`, or `repositories.id`. Not a foreign key: events survive subject deletion. |
| actor | text | Scan lifecycle events use the skill name or scan kind. Finding mutations use the helper's `by` value; browser edits leave it empty because there is no session user. Authenticated skill API mutations instead identify the scan and its skill from the bearer-token lookup, not client-supplied text. Repository events leave it empty rather than inventing an operator identity. |
| source | text | Existing provenance enum: `tool`, `model_suggested`, `analyst`, or `system`. Worker lifecycle events use `system`; finding events preserve the mutation's source; operator-initiated repository and scan-control events use `analyst`. Enqueue-failure recovery and automatic cancellations use `system`. |
| payload | text | JSON metadata. Scan events include execution metadata and terminal metrics. Finding events include `repository_id`, `field`, `old_value`, and `new_value`; skill API events also include the authenticated `scan_id` and `skill_name`. Repository events include only `repository_id`, `name`, and `full_name`, not URLs, configuration or raw metadata. Reports, transcripts, and bearer tokens are not copied. |
| created_at | datetime | |

Finding status and severity events are written by `WriteFindingField`, with severity-cap changes also covered by `ReconcileFindingSeverityCap`. `SetFindingLabels` writes label events using sorted, distinct name arrays, including `[]` for an empty set. The mutation, existing field history where applicable, and event commit or roll back together. Unchanged values or label sets produce no event. Existing history rows are not backfilled into the event table. Direct SQL/import paths that bypass these helpers and other finding fields are outside this event surface.

Repository creation events cover single/bulk additions, organization imports, dependent additions, operator-confirmed SBOM resolution and report imports (including the ingest-skill fallback). Existing repositories do not produce another creation event. Parsed report imports write the event inside the import transaction, so a failed import also rolls back the repository and its event. Browser and operator API deletions use the same transactional helper; rejected or failed deletions produce no deletion event. Repository rows and their events commit or roll back together, and deletion retains earlier audit events. Prefetch, scan enqueueing and filesystem cleanup remain outside the mutation transaction, so `repo.created` does not imply that a scan was queued and `repo.deleted` does not certify filesystem cleanup. Direct database writes that bypass these helpers are not covered; existing rows are not backfilled.

Scan-control events cover single/bulk operator retries, resumes, queued pauses and cancellations. They leave `actor` empty because there is no authenticated operator identity. Payloads contain `repository_id`, `old_status` and `new_status`, plus retry lineage (`parent_scan_id` and, when present, `resumed_from_scan_id`). They do not copy session identifiers, feedback, transcripts, tokens or raw enqueue errors. Retry events belong to the newly created scan; an empty `old_status` means creation, not a transition of its parent.

`scan.retry_requested` commits with the new retry row and `scan.resume_requested` with the paused-to-queued transition. Neither certifies delivery to the queue or execution. Queue writes remain outside these database transactions. If enqueueing fails, `scan.retry_enqueue_failed` commits with marking the new row failed, or `scan.resume_enqueue_failed` with restoring the existing row to paused. A failed recovery transaction leaves both the state and its event unchanged and returns an error; request events remain append-only. `scan.started` is still emitted only by the worker when it claims a scan. Automatic enqueues do not create operator retry events.

Queued pauses and direct cancellations write `scan.paused` or `scan.cancelled` in the same transaction as the guarded state update, only for affected rows. The worker's own pauses of queued scans, after an account error or under the overage policy, write `scan.paused` the same way, and its automatic resume writes `scan.resume_requested`, or `scan.resume_enqueue_failed` when restoring the row to paused, with source `system`. `GET /api/v1/audit/queue-depth` replays these events to keep paused hours out of the queue depth once a resume has cleared them from the row. An in-flight cancellation instead records `scan.cancel_requested` before signalling the runner; it does not claim a terminal outcome. Repeated requests with the same reason for that in-flight attempt do not add another request event. The worker continues to record the eventual lifecycle outcome separately. Audit-write failures prevent the state change or cancellation signal. Bulk database updates and their events commit or roll back together; later per-scan queue operations and running-scan cancellation requests may succeed or fail independently.

Disclosure events cover the actions around reporting a finding. All carry `repository_id` and none copy draft text, message bodies, contact names, attachment names or tokens.

- `disclosure.requested` (subject `finding`) records a launch of an external-reporting skill: `disclose`, `report-upstream` or `public-issue`. It commits with the new scan row and carries `scan_id` and `skill_name`. A launch from the browser uses source `analyst` with an empty actor. A launch through the skill API, such as a skill chaining a disclosure, uses the same source as other skill API writes. Its actor names the calling scan. The payload records that scan as `caller_scan_id` and `caller_skill_name`, keeping `scan_id` and `skill_name` for the launched scan. Launches rejected before a scan exists (such as a pending federation claim) write nothing. Like retry events it does not certify queue delivery or that a draft was produced.
- `disclosure.vince_submitted` (subject `finding`, source `analyst`) commits with the VINCE submission row, reference, communication and `reported` status write. The payload holds `submission_id`, `vrf_id` and a boolean `attachment`, not the attachment name.
- `disclosure.akrites_submitted` (subject `finding`, source `analyst`) commits with the Akrites communication and `reported` status write once intake returns a receipt. The payload holds `submission_id` and the number of `attachments`, never the receipt, which grants access to intake status.
- `disclosure.pvr_submitted` (subject `finding`) commits with the PVR submission row, `ghsa-upstream` reference, communication and `reported` status write that `report-upstream` records through the skill API, attributed like other skill API writes. The payload holds `submission_id`, `ghsa_id` and `url`.
- `disclosure.draft_updated` (subject `finding`) is written by `WriteFindingField` for the `disclosure_draft` field, so analyst edits and skill-written drafts are both covered, with skill API writes attributed to the scan like other finding events. The payload holds `field` plus `old_length` and `new_length` in characters, never the draft. A save that leaves the draft unchanged writes nothing.
- `disclosure.communication_recorded` (subject `finding`) is written by `AddFindingCommunication` in the same transaction as the communication row. The source is `analyst` for the form, `model_suggested` or `analyst` for the skill API (matching finding field writes) and `system` for the VINCE submission. The payload holds `communication_id`, `channel`, `direction` and a boolean `offered_help`, not the body or the free-text actor. Skill API calls identify the scan and skill from the bearer token.
- `disclosure.channel_changed` (subject `repository`) records a changed disclosure channel, only when the trimmed value differs from the stored one. The payload holds `scope` (`repository` or `subproject`), `old_value` and `new_value`, plus `subproject_id` and `subproject_path` for a subproject. Channels are published security contacts rather than secrets, so both values are kept. Analyst edits use source `analyst` with an empty actor. The maintainers skill uses `model_suggested` with the skill name as actor. A channel imported from a federation feed uses source `system` with the feed as actor. The import only replaces a channel that still holds the value it read, so an address written in the meantime is kept and no event is written for it.

Each disclosure event commits or rolls back with the write it describes. Direct SQL that bypasses these helpers is not covered and existing rows are not backfilled.

## package_alternatives

Operator-curated migration targets for repositories classified as abandoned or
zombie. The finding migration guide and dependent campaign tracking join on
this table instead of reparsing notes or reports.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | Source repository this alternative applies to. |
| p_url | text | Package URL of the fork, successor, or equivalent package. Unique with `repository_id` and `kind`. |
| kind | text | One of `fork`, `successor`, or `equivalent`. |
| note | text | Operator note explaining why this is a credible migration target. |
| created_at | datetime | |
| updated_at | datetime | |

## scans

One row per skill execution or external import. `skill_name` / `skill_version` pin which skill ran; for imports `skill_name` records the originating tool.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | References `repositories.id`. Cascade delete. |
| kind | text | `skill` for native scans, `import` for findings ingested via `POST /api/v1/import`, `schedule` for the scheduler's skipped-run trace rows (never queued). |
| status | text | `queued`, `paused`, `running`, `done`, `failed`, `skipped`, `cancelled`. Stale `running` rows are swept to `failed` on startup. `skipped` rows are written terminal by the scheduler when a due run decides not to enqueue (remote HEAD unchanged, scan in flight, ...) and by the worker for a queued scan whose group budget is already spent; `error` carries the reason. |
| status_priority | integer | Denormalised sort key for the scans index: 0 running, 1 queued, 2 paused, 3 terminal. |
| model | text | Claude model ID resolved from the explicit scan model, skill model preference, or skill default model tier at enqueue time. |
| effort | text | Claude `--effort` level (`low`–`max`) snapshotted from the runtime setting at enqueue. Empty on legacy rows; the runner falls back to its configured default. |
| skill_id | integer FK | References `skills.id`. Null for legacy non-skill rows. |
| skill_version | integer | Version of the skill at run time; the skill row's `version` bumps on every edit so older scans stay readable. |
| skill_schema_version | integer | Snapshot of the skill frontmatter `metadata.scrutineer.version` at enqueue time. Used by the benchmark page to attribute expected-finding results to the report schema/version the skill was asked to emit. |
| skill_name | text | Denormalised skill name for UI display. |
| finding_id | integer FK | Set when the scan is finding-scoped (verify/critic/patch/disclose/exposure). References `findings.id`. |
| dependent_id | integer FK | Set on `exposure` scans only. References `dependents.id`; identifies which downstream consumer the skill is auditing for reachability of the upstream finding. |
| baseline_scan_id | integer FK | Set on a fix-validation scan (`POST /repositories/{id}/validate-fix`). References the baseline `scans.id` the fix ref is diffed against. Marks the scan as a validation anchor (the auto triage funnel skips it) and, when it finalises, drives the fingerprint diff written back to `report`. Null on ordinary scans. |
| remediation_attempt_id | integer FK | Set on a `reattack` scan and pinned at enqueue time to the exact immutable `remediation_attempts.id` under test. Prevents a newer patch run from changing what an already queued re-attack validates. Null on every other scan. |
| api_token | text | Per-scan bearer token that the skill presents when calling `/api`. Only valid while the scan is running. |
| ref | text | Git ref to checkout after cloning. Empty means the default branch. |
| skills_repo_sha | text | Commit of `-skills-repo` resolved at startup and stamped on every skill scan. Empty when `-skills-repo` is unset or for `import` scans. |
| sub_path | text | Scopes code analysis to a sub-folder of the clone (monorepo packages). Empty means repo root. |
| rescan_mode | text | `full` for ordinary scans, `diff` for scans that compare the current commit against a baseline. Requested diff scans can fall back to `full` when no baseline exists or the diff is too large. |
| verification_feedback | text | Optional operator guidance for one finding-scoped `verify` run, limited to 4000 UTF-8 bytes. Snapshotted at enqueue, included in its recipe, and preserved by single and bulk retries. Not a verdict or a replacement for the finding's reproduction. |
| diff_base_scan_id | integer FK | Baseline scan chosen for a diff rescan, or the caller-pinned baseline. References `scans.id`. Null for full scans and for diff requests that fall back before a baseline is resolved. |
| diff_base_commit | text | Baseline commit used to generate `diff.patch` and `changed_files.json`. Empty for full scans. |
| diff_threat_model_scan_id | integer FK | Prior `threat-model` scan staged as `old_threat_model.json` for a diff-aware run, when one is available. |
| diff_stats | text | JSON metadata for the generated diff: base/head commits, changed-file count, patch size, file statuses, staged file names, and limits. |
| coverage | text | JSON coverage metadata. Diff scans record requested versus actual mode and fallback reasons; threat-model scans also record whether the repository working model was updated or skipped for a small diff. Runtime requirements record worker-owned `preflight` with static `status`, `missing`, `degraded`, and optional `error`. When enabled, `preflight.backend` includes sanitized cached live probe evidence and its `scan_preflight_receipts` ID. Blocked or degraded preflight keeps completeness partial. |
| scan_group | text | Groups a cohort of scans launched as one batch (Scan-all-subprojects, a single New-scan run, or a Diff rescan group). Each sibling streams a finding to `POST /repositories/{id}/findings` the moment it confirms it and reads `GET /repositories/{id}/findings?scan_group=...` before reporting, so an in-flight skill sees what a sibling has filed so far — not only after that sibling finishes — and can avoid re-filing it. The endpoint refuses a streamed finding whose `trace`, `boundary` and `validation` are all missing or shorter than 20 characters. Empty when not part of a batch. |
| focus_area | text | Normalized JSON snapshot of the input-processing focus area assigned to a split `security-deep-dive`. It keeps queued work reproducible if repository `scan_config` changes. Empty means the scan is unscoped and covers its normal repository or subproject scope. |
| triage_scan_id | integer | Nullable ID of the triage scan that requested the pipeline child. Preserved through threat-model fan-out and retries; used to bound automatic exploration to one extra audit per triage invocation. |
| fallback_from_scan_id | integer | Nullable ID of the failed threat-model scan that triggered an unscoped audit. Preserved in retries and the scan recipe. A matching failed parent in the same group, repository, ref and subpath permits the audit to proceed past failed prerequisites; in-flight prerequisites still block. |
| exploration_mode | text | Empty for ordinary scans; `random-dig` for an independent source audit or `adversarial-sweep` for an audit that challenges one threat-model exclusion. Its callback token only permits validating its own report. Exploratory scans cannot serve as diff baselines. |
| exploration_path | text | Repository-relative source directory selected for an exploratory audit, or `.` for root-level random source. Persisted before the agent starts and preserved on retries. |
| candidate_experiment | text | Name of the `candidate_experiments` entry a candidate scan trials. Empty on every production scan. Written once at insert by the enqueue path, from the operator config for a new candidate or from the parent row for a retry, and never updated afterwards. See [candidate-experiments.md](candidate-experiments.md). |
| candidate_of_scan_id | integer | Nullable ID of the production scan a candidate trials. Non-null marks the row as a candidate: the worker refuses to write findings or repository state from it other than the remeasured `disk_bytes`, and the scheduler, the diff baseline pick, prerequisites, the repository's latest-scan rows, the repository report's deep dive and the skill API leave it out. Written once at insert like `candidate_experiment`. Distinct from `baseline_scan_id` (fix validation) and `diff_base_scan_id` (diff rescan). The partial unique index `idx_scans_candidate_root` on `(candidate_of_scan_id, candidate_experiment)`, limited to rows with `candidate_of_scan_id` set and `parent_scan_id` null, allows one root candidate per baseline and experiment while leaving retries free. |
| candidate_config_sha256 | text | Fingerprint of the experiment's skill, model, effort, cost cap and prompt digest at enqueue, written once at insert. Dispatch cancels a queued candidate, and a retry is refused, when the live experiment no longer matches it. Empty on production scans. |
| staged_threat_model_sha256 | text | SHA-256 of the `threat_model.json` bytes the worker staged into the workspace, after promotion filtering. Written by the worker for production and candidate scans alike. Empty when nothing was staged, including every sub_path scan and random digs. |
| profile | text | Runner profile that ran the scan (e.g. `php`). Empty = the default runner image. Set explicitly via `?profile=` or auto-detected from the clone by `brief` before launch; persisted so retries reuse the choice. |
| egress_policy | text | Name of the `scan_egress_policies` entry the operator picked for this scan in the Run skill menu. Empty when the scan has none. Set only from the operator UI and carried on retry; the skill API and automatic follow-up scans never set it. |
| backend | text | Agent CLI (`-backend`) that ran the scan: `claude`, `codex`, `opencode`, `copilot`, or `antigravity`. Stamped by the worker so a retry after switching `-backend` starts fresh instead of passing one harness's session id to another's resume command. Empty on rows predating the column or that never reached the runner. |
| backend_version | text | Version the agent CLI reported for the run: `<binary> --version` inside the image the scan ran, the language profile's when one applies, probed once per image digest. Empty under `--no-container`, when it could not be read, when the scan failed before its profile was resolved, or on rows predating the column. The benchmark comparison lists it per configuration. |
| provider | text | Provider prefix selected from an OpenCode model id, such as `groq` or `kiro`. Empty for other backends. |
| runner_image | text | Base image the scan ran on, the OpenCode provider image or the runner image, before the language profile is layered on it. Empty under `--no-container`. |
| runner_image_digest | text | Locally resolved registry digest, or immutable local image id when the image has no registry digest. The benchmark comparison lists it per configuration. |
| commit | text | Git HEAD at scan time. |
| started_at | datetime | |
| finished_at | datetime | |
| cost_usd | real | Cost charged to this scan. Repeated cumulative totals add nothing. Resumed sessions subtract previously recorded spend. Backends without reported costs use token-price estimates. Stays 0 for a model no price table knows; the UI shows a scan with tokens but no cost as "unpriced". |
| session_cost_usd | real | Highest reported cumulative cost of the agent session. Retries reuse the immediate parent's value when the session matches; a fresh session starts at zero. Defaults to zero on older scans, whose historical costs remain unchanged. |
| turns | integer | Number of claude turns. |
| input_tokens | integer | Input tokens billed. |
| output_tokens | integer | Output tokens billed. |
| cache_read_tokens | integer | `cache_read_input_tokens` from the result event. |
| cache_write_tokens | integer | `cache_creation_input_tokens` from the result event. |
| max_turns_hit | boolean | True when the scan is `done` with partial output because Claude hit the configured max-turns cap. Such scans keep their session id so Retry can resume. |
| max_cost_usd | real | Optional per-scan spend cap in USD. 0 means no cap. |
| cost_capped | boolean | True when the scan is `done` with partial output because the running cost estimate reached `max_cost_usd`. Such scans keep their session id so Retry can resume with a fresh budget. |
| prompt | text | Activation prompt sent to claude. The skill body lives in the Skill row, not here. |
| report | text | The skill's primary output. JSON for parsed kinds, freeform for everything else. On a fix-validation anchor (`baseline_scan_id` set) it is replaced, once the scan finalises, by the JSON validation report: the resolved/surviving/new fingerprint diff against the baseline plus the finding-scoped verify verdicts. |
| refusal_audit | text | Structured post-report `security-deep-dive` follow-up listing analysis the agent declined or skipped. Kept separate from the primary report. |
| refusal_audit_warning | boolean | Denormalized flag set when `refusal_audit` reports a refusal or one or more skipped paths; used to flag incomplete coverage in scan lists. |
| log | text | Line-by-line transcript of the scan. Streamed to the UI via SSE. The scan's API token and model proxy tokens are replaced with `[redacted]`. So are environment values of at least 16 bytes in variables whose names end in `_API_KEY`, `_TOKEN`, `_AUTH_CONTENT`, `_SECRET`, `_ACCESS_KEY` or `_PASSWORD`. Other variables are not redacted. |
| error | text | Error message if the scan failed. Redacted like `log`. |
| findings_count | integer | Denormalised count of findings parsed from the report. |
| created_at | datetime | |
| updated_at | datetime | |

## scan_group_budgets

Optional shared spend cap for every scan in one `scan_group`, including scans
that join the group later. There is no group row otherwise, so a group has a
budget only when one was set where it was launched.

| Column | Type | Notes |
|---|---|---|
| id | integer | Primary key. |
| scan_group | text | Group id from `scans.scan_group`. Unique. |
| repository_id | integer | Repository the group was launched on. |
| max_cost_usd | real | Spend cap in USD shared by the group. |
| created_at | datetime | |

## scan_preflight_receipts

Append-only runtime extensions of the immutable claim-time scan recipe. Created transactionally with coverage before a live-backend-preflight-gated skill starts. A unique `(scan_id, probe_id)` prevents duplicate receipts on retries that reuse the same cached result. Repository deletion removes its scans' receipts. The in-memory cache is not restored from this table after restart.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | Referenced by `coverage.preflight.backend.receipt_id`. |
| scan_id | integer | Owning scan. |
| probe_id | text | Random identity of the actual probe, shared across scans that reuse it. |
| recipe_sha256 | text | Digest of the exact claim-time `scans.recipe` JSON; empty for legacy scans without a recipe. |
| report | text | Sanitized probe JSON with configuration digest, status, timestamps, rate-limit/reset metadata, reuse flag and usage. Never contains raw CLI output or credentials. Probe usage is added once to the originating scan's totals in the receipt transaction; cached reuse is not charged again. |
| created_at | datetime | Time the scan pinned this probe. |

## expected_findings

Operator-supplied benchmark targets for a repository. Each row is a known file/CWE pair that model-backed scans should rediscover. Matching ignores line numbers, treats CWE case-insensitively, and currently compares Medium+ findings for benchmark metrics. Each scan is scored on its own `finding_observations` rows, so a rediscovery deduplicated into an earlier finding still counts for the later scan. A finding row its scan recorded no observation for, because the scan predates that table or the observation write failed, is scored from the row itself, on its primary location alone once a later scan has rewritten its locations.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | References `repositories.id`. Cascade delete. Part of the unique key with `file` and `cwe`. |
| file | text | Repository-root-relative path, without line number. Absolute paths and parent-directory traversal are rejected by the write path. Part of the unique key with `repository_id` and `cwe`. |
| cwe | text | Normalised CWE identifier, e.g. `CWE-79`. Part of the unique key with `repository_id` and `file`. |
| cve | text | Optional external CVE identifier for operator context. Not used for matching. |
| note | text | Optional free-text note explaining the expected target. |
| created_at | datetime | |
| updated_at | datetime | |

## skills

One row per installed skill. Loaded from `skills/` directories on disk or the UI. Editing a skill creates no new row but bumps `version`.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| name | text, unique | Matches SKILL.md `name` frontmatter. |
| description | text | |
| license | text | |
| compatibility | text | |
| allowed_tools | text | From SKILL.md `allowed-tools`. |
| metadata | text | Raw frontmatter metadata map as JSON. Scrutineer reads `scrutineer.output_file` and `scrutineer.output_kind` from here. |
| body | text | Markdown body after the frontmatter. The prompt. |
| schema_json | text | Optional schema.json contents. |
| output_file | text | Relative path the skill writes to. Promoted from metadata. |
| output_kind | text | Parser key: `findings`, `maintainers`, `packages`, `advisories`, `dependencies`, `finding_dedup`, `repo_metadata`, `repo_overview`, `subprojects`, `posture`, `compliance`, `verify`, `critic`, `patch`, `reattack`, `threat_model`, `exposure`, `freeform`. Promoted from metadata. |
| version | integer | Bumps on every save. |
| active | boolean | |
| requires_remote | boolean | When true, scrutineer refuses to enqueue this skill against a local-directory repository (file:// URL). Set via `scrutineer.requires_remote: true` in SKILL.md frontmatter. Use for skills that depend on a forge URL or remote-only data (advisories, exposure, fork, maintainers, metadata, packages, report-upstream). |
| recurse_submodules | boolean | When true, remote scans initialize recursive depth-one Git submodules before the skill runs. Set via `scrutineer.recurse_submodules: true` in SKILL.md frontmatter. |
| full_history | boolean | When true, remote scans clone full Git history into a separate cache before the skill runs. Set via `scrutineer.full_history: true` in SKILL.md frontmatter. |
| requires_profile | text | Constrains the skill to a single registered runner profile (e.g. `php`). Empty means no constraint. Set via `scrutineer.requires_profile` in SKILL.md frontmatter. Enqueue returns 400 when the requested profile mismatches; the worker fails the scan when auto-detection resolves to a different profile. |
| requires_commands | text | Newline-joined executable names checked on the runner's PATH before model execution. Empty means no command requirements. |
| requires_features | text | Newline-joined runtime feature names checked before model execution: `network-egress`, `docker-in-docker`, or `fuse`. Requirements do not grant capabilities. |
| degraded_mode | boolean | Allows missing declared capabilities to produce a degraded run with partial coverage instead of blocking. Defaults to false; probe execution failures always block. |
| poc_field | text | `validation`, `reproducer`, or empty. Set via `scrutineer.poc_field`; names the report field whose PoC Markdown is validated before ingestion. |
| paths | text | Newline-joined shell-glob allow-list from `scrutineer.paths`. When non-empty, the skill sees only matching files inside the workspace `src/` and the builtin skip list is bypassed. |
| ignore_paths | text | Newline-joined shell-glob deny-list from `scrutineer.ignore_paths`. Always layered on top of the active include set. |
| source | text | `bundled`, `local`, `remote`, or `ui`. |
| source_path | text | Directory on disk (for bundled/local/remote). Empty for UI-created. |
| source_hash | text | sha256 of SKILL.md + schema.json. Used by the loader to detect changes. |
| created_at | datetime | |
| updated_at | datetime | |

## findings

One row per vulnerability. Lifecycle columns are mutated through `db.WriteFindingField`, which logs every change to `finding_history`. Report ingestion drops a finding whose `trace`, `boundary` and `validation` are all missing or shorter than 20 characters when the producing skill's schema requires those fields.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| scan_id | integer FK | The scan that first produced this finding. Cascade delete. |
| repository_id | integer FK | Denormalised from scan so list queries skip the join. |
| commit | text | Denormalised from scan. |
| sub_path | text | Denormalised from scan; sub-folder the finding's `location` is relative to. |
| model | text | Model that first produced the finding, denormalised from the producing scan. For bundle imports it is the exporting instance's producing model. Deterministic imports (SARIF, CSV, markdown) record no model — their synchronous import scan carries none — while the queued `ingest` skill fallback records its own ingest model. Backfilled on startup; empty when the producing scan recorded no model. |
| fingerprint | text | Content hash for cross-scan dedupe; `(repository_id, fingerprint)` is indexed. |
| last_seen_scan_id | integer | Most recent scan that re-observed this fingerprint. |
| last_seen_commit | text | Commit at re-observation. |
| seen_count | integer | Total times re-observed across rescans. |
| missed_count | integer | Consecutive same-skill full-repo rescans where the fingerprint did not reappear; reset on next re-observation. Focus-area scans and runs stopped by a cost cap or turn limit never increment it because their coverage is incomplete. Non-zero is a hint the issue may be fixed upstream. |
| last_missed_scan_id | integer | Scan where it most recently went missing. |
| finding_id | text | ID within the originating report, e.g. `F1`. |
| sinks | text | Comma-joined sink IDs. Links to the threat model tab. |
| title | text | |
| severity | text | `Critical`, `High`, `Medium`, `Low`. |
| severity_caps | text | Newline-delimited deterministic reasons that cap the current severity. Written from host-reconciled verification controls and typed, evidence-backed attacker prerequisites. |
| severity_calibration_incomplete | boolean | True when an unknown severity, unknown or not-attempted prerequisite, unresolved control assessment, or unavailable control resolution prevented complete calibration. Unknown inputs never lower severity. |
| confidence | text | `high`, `medium`, `low`; how certain the audit is. |
| status | text | Lifecycle state: `new`, `enriched`, `triaged`, `ready`, `reported`, `acknowledged`, `fixed`, `published`, `rejected`, `duplicate`, `not_security`. |
| cwe | text | e.g. `CWE-352`. Tooltips come from the embedded MITRE catalogue. |
| location | text | Primary `file:line` or `file:start-end`. |
| locations | text | Newline-joined set of every `file:line` that hit the same fingerprint in this scan. `location` is the first; the rest render as a `+N` badge and an expandable list on the finding page. Empty on rows that predate the column until the next rescan. |
| snippet | text | Source excerpt around `location` (a few lines either side), captured at ingest while the scanned checkout is still on disk. Renders as a fenced code block in the markdown report. Empty for rows written before the column, locations without a line, or paths that did not resolve to a readable file in the checkout; not backfilled. Refreshed on re-observation, never wiped when a later scan cannot recompute it. |
| reachability | text | `reachable`, `harness_only`, `unclear`. `harness_only` is a real bug but not disclosable as a vulnerability on its own. |
| quality_tier | text | `high` (heap overflow, UAF, type confusion, controllable write, shell/eval injection) or `low` (stack exhaustion, assertion failure, fixed-offset null deref, log injection). |
| rule | text | Optional bug family the reporting skill gave, as a lowercase slug (`path-traversal`). Part of the finding's identity (#1335). Indexed. |
| anchor | text | Optional short name for the broken root control, independent of file layout. Findings with the same `rule` and `anchor` describe one root cause. |
| instance | text | Optional site label when one root cause is independently attackable at several sites. |
| imported_from | text | Originating tool name when the finding came in via `POST /api/v1/import`; empty for native scans. |
| affected | text | Version range, e.g. `>=0.2.0, <=4.0.5`. |
| cve_id | text | e.g. `CVE-2026-12345`. |
| ghsa_id | text | GitHub Security Advisory id, e.g. `GHSA-xxxx-xxxx-xxxx`; set once the advisory is published on GitHub. |
| cvss_vector | text | CVSS v3.x base vector, e.g. `CVSS:3.1/AV:N/AC:L/...`. |
| cvss_score | real | Derived from `cvss_vector` on write. Cleared when the vector is empty or unparseable. |
| cvss_v4_vector | text | CVSS v4.0 base vector, e.g. `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`. Stored independently of `cvss_vector` because the v4 metric set and scoring formula differ. |
| cvss_v4_score | real | Derived from `cvss_v4_vector` on write. Cleared on empty/unparseable, same as the v3 score. |
| fix_version | text | |
| fix_commit | text | |
| release_tag | text | Tag of the upstream release that first contained the fix (e.g. `v2.3.1`). Set by the release-watch skill once `status=fixed`. |
| release_url | text | Permalink to the release page. |
| released_at | datetime | When the release was published upstream. Together with `release_tag` and `release_url`, these close the gap between fix-landed and fix-shipped for the metrics in dora-metrics. |
| resolution | text | `fix`, `migrate`, `workaround`, `adopt`, `wontfix`. |
| disclosure_draft | text | Draft advisory text. |
| suggested_recipients | text | File-level owners for the finding's `location`: CODEOWNERS entries or, absent those, recent non-bot committers. Comma-joined free text with provenance. Usually produced by the `disclose` skill, but also editable via the finding form and the PATCH API. |
| federation_claim_contacts | text | Peers that answered the outbound claim-check with a match when this finding was about to be reported, comma-joined as `<peer> (<contact>)`. Non-empty means the attempt was refused so the analyst coordinates first, and is itself the acknowledgement: the next attempt goes through. Cleared by any status change, so a claim never outlives the transition it was recorded for. See [interchange.md](interchange.md). |
| federation_claim_at | datetime | When that claim-check ran. Cleared with `federation_claim_contacts`. |
| assignee | text | Free-text. |
| duplicate_of_id | integer, indexed | The canonical finding that `finding-dedup` merged this one into. Only meaningful while `status` is `duplicate`. Used to gather the duplicate's observations onto the canonical finding; zero for findings never merged. When the report names a `better_evidence_id` and the canonical is `new`, `enriched` or `triaged`, `finding-dedup` also copies that duplicate's report prose (title, sinks, summary, trace, boundary, validation, reach and prior art, never the location) onto the canonical, logging each field to `finding_history` (analyst-edited fields are skipped). The summary moves only with the validation it describes, and is cleared when that duplicate has none. |
| suggested_fix | text | Unified diff from the `patch` skill that passed the applicability gate. Empty when no patch run or the gate rejected it. |
| suggested_fix_commit | text | Sha the suggested_fix applies cleanly against. |
| breaking_change | text | `breaking`, `non_breaking`, or `unknown`; verdict of the `breaking-change` skill on the suggested fix. Empty when the skill has not run. |
| breaking_change_rationale | text | Human-readable rationale plus the list of affected dependents from the same skill run. |
| exploited_in_wild | text | Analyst's call: `yes`, `no`, or empty (unknown). On the OSS-SIRT intake list; surfaced on the finding page, in the OSV `database_specific` block, in the CSAF audit notes, and in the markdown report. Automation never writes this. |
| exploited_in_wild_evidence | text | Free-text source note: researcher, ticket link, traffic observation. |
| mitigation | text | Markdown body from the `mitigate` skill: workarounds consumers can apply before the fix ships, plus detection guidance. |
| mitigation_semgrep | text | Optional YAML semgrep rule from the same skill that flags the vulnerable pattern. Empty when no rule was warranted. |
| minimized_reproducer | text | Reduced reproduction from the `minimize` skill, as Markdown with each file in a fence named `language filename=path`. Stored beside `validation` and the captured PoC, which it never replaces. Empty until a minimize run confirms one. |
| production_viability | text | Cached latest critic verdict: `VIABLE`, `NON_VIABLE`, `SAMPLE_OR_TEST`, or `CONDITIONAL_VIABLE`. Indexed for finding-list filters. Empty before the first critic assessment; the immutable source record lives in `finding_attack_paths`. |
| last_revalidate_verdict | text | Cached latest verdict from the `revalidate` skill (`true_positive`, `false_positive`, `already_fixed`, `uncertain`). Indexed so the audit queue can filter without scanning `finding_notes`. Empty when revalidate has not run on this finding. |
| novelty | text | Upstream novelty state from the bounded host-side history check and revalidate classification: `unfixed`, `fixed`, `unclear`, or `not_checked`. Indexed; empty before a novelty check has run. |
| novelty_checked_commit | text | Repository HEAD compared with the finding's scanned commit by the latest novelty check. |
| novelty_checked_at | datetime | When the latest novelty check ran. Null before the first check. |
| summary | text | The audit agent's one-paragraph summary of four sentences: the affected package, version and entry point, the minimum conditions for a security bug, what the bug is, and the proof of concept result with the path it took and the operating system it ran on. Shown under the title on the finding page. Written by `security-deep-dive` and carried by a Scrutineer bundle import, empty for findings from other skills and other imports. |
| trace | text | Step 1 prose. Markdown. |
| boundary | text | Step 2. |
| validation | text | Step 3: reproduction. |
| prior_art | text | Step 4. |
| reach | text | Step 5: dependent exposure. |
| rating | text | Step 6: severity justification. |
| dup_check | text | The audit agent's one-sentence rationale for why this finding is distinct from siblings already filed under the same `scan_group`: which it compared against and why this is not a duplicate. The dedup judge weighs it alongside fingerprint matching. Empty for skills that do not emit it. |
| created_at | datetime | |
| updated_at | datetime | |

Notes, communications, references, labels, and history live in separate tables (see below).

## finding_labels + finding_labels_join

Tags independent of the status lifecycle. `finding_labels_join` is the many-to-many.

| Column | Type | Notes |
|--------|------|-------|
| finding_labels.id | integer PK | |
| finding_labels.name | text, unique | e.g. `wontfix`, `needs-info`. Defaults seeded at startup. |
| finding_labels.color | text | CSS hex for the badge. |
| finding_labels.created_at | datetime | |

## finding_notes

Timestamped internal notes on a finding. Replaced the old `findings.notes` column.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | Cascade delete. |
| body | text | |
| by | text | Free-text author: the skill name for a note a skill writes, `analyst` for one added from the finding page. Empty when the writer gave none. |
| created_at | datetime | |

## finding_reviews

Structured human verdicts on a finding, mirroring the revalidate skill's
enum so reviewer agreement with the model is computable. Populated by the
`/audit` page and its browser-only `POST /findings/{id}/reviews` form. The
scan-token API can list reviews but cannot create them. The audit queue excludes
findings that already have a row here.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | Cascade delete. |
| verdict | text | `true_positive`, `false_positive`, `already_fixed`, `uncertain`. |
| reason | text | Free-text justification, at most 4096 characters (Unicode code points) after trimming whitespace on new reviews. Required for false-positive reviews and every browser rejection. |
| automated_outcome | text | Snapshot of the automation verdict (typically the latest revalidate verdict) at review time. Empty when no automation has spoken or the decision is not an assessment of automation. Rejection-dialog decisions leave this empty and do not affect agreement metrics. |
| reviewer | text | Optional free-text reviewer identity. |
| source_scan_id | integer | Snapshot of the finding's most recent observation scan, falling back to its original scan. Zero on legacy reviews. |
| source_commit | text | Commit of that observation. |
| finding_fingerprint | text | Identity fingerprint at review time; not proof that two bugs are equivalent. |
| finding_path | text, indexed | Repository-relative source path at review time, normalized using the finding's subproject path. |
| cwe | text | CWE at review time. |
| created_at | datetime | |

Browser rejection records a review and the lifecycle change in one transaction. The analyst selects false positive, already fixed, or other/not actionable (`uncertain`); only the latest false-positive review on a still-rejected finding is eligible for skill feedback. Legacy reviews without observation snapshots are excluded rather than attributed retroactively. Reviewer names are operator-supplied labels, not authenticated identities.

### Promotion

The host can promote a surviving decision into the repository threat model's `known_non_findings`. A finalized `revalidate` scan with verdict `false_positive` that lists a review in its structured `analyst_feedback_ids` records a confirmation when that review is currently eligible for the finding's repository and file and belongs to a different finding. Other verdicts, IDs mentioned only in the free-text `reason` and ineligible IDs record nothing.

A diff-mode `security-deep-dive` scan is the second confirmation source. A review ID in a `ruled_out` entry's structured `analyst_feedback_ids` records a confirmation at the scan's commit when the review is currently eligible and at least one of that entry's `sinks` resolves, through the report's inventory, to a `location` in the review's repository-relative file. IDs mentioned in `reason`, findings or anywhere else, full-mode deep dives, entries whose sinks are all in other files and ineligible or unknown IDs record nothing. A review is confirmed at most once per scan however many entries cite it. The confirmation uses the review's own finding as `finding_id`.

A decision is promoted once its confirmations from both sources span at least 3 distinct commits, not counting the review's own `source_commit`, so a deep dive and a revalidate at the same commit count once. At least one of those confirmations must come from `revalidate` at a commit other than `source_commit`: deep-dive confirmations alone never promote however many commits they span. It must also still be eligible. The host merges one entry into the existing threat-model JSON object with `reported_as`, `why_safe` (the analyst's reason) and a host-owned `promoted_from` object (`review_id`, `finding_id`, `source_commit` and the confirming `scan_id`/`commit` pairs). A repository without a threat-model object is skipped silently and a later confirmation retries. Staging filters the contract against current eligibility before writing `threat_model.json`, so a reopened or superseded decision never suppresses anything. The `threat-model` skill itself is staged a contract with every promotion stripped, so it cannot re-emit one without `promoted_from` and launder it into a model-authored entry. A refresh carries over only the promotions whose decision is still eligible, so a retired one leaves the stored contract at the next refresh. A threat-model refresh strips any `promoted_from` the model wrote and carries the host's promoted entries over from the previous contract. It rejects a report whose `known_non_findings` is not an array but carries `promoted_from`, keeping the previous contract. Promotions live only in the repository contract: the copy of a raw threat-model scan report that skills read through `GET /scans/{id}` and the `old_threat_model.json` staged for diff threat-model runs both have every promoted entry stripped, so a stale copy cannot keep suppressing findings after retirement. Deleting a finding also deletes confirmations that relied on its reviews.

## feedback_confirmations

One row per revalidate or diff-mode deep-dive scan that relied on an analyst decision. Used only to count independent confirmations for promotion.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| review_id | integer, indexed | The `finding_reviews` row that was cited. Unique with `scan_id`, so retried scans never double-count. |
| scan_id | integer | The confirming scan. |
| finding_id | integer | The finding that scan revalidated or, for a deep dive, the finding the cited review belongs to. Rows are removed when that finding is deleted. |
| commit | text | Commit the confirming scan audited. |
| source | text | `revalidate` or `security-deep-dive`. Rows that predate the column read as `revalidate`. |
| created_at | datetime | |

## finding_pocs

Stores the first successful PoC capture for each finding. Captures survive scan cleanup and are deleted with the finding; later observations and verification runs do not replace them.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK, unique | References `findings.id`; cascade delete. |
| scan_id | integer | ID of the scan that captured the files; no foreign key. |
| commit | text | Source commit recorded by the capturing scan, or for an OSS-CRS import the finding's revision, and only PoVs a bug candidate at that revision names are captured. |
| files | blob | JSON array of files, each with `path`, base64-encoded `data`, `sha256`, and optional `executable`. |
| created_at | datetime | Capture time. |

Each capture holds at most 64 regular files, with limits of 1 MiB per file and 2 MiB total. Capture rejects links, special files, unsafe paths and filename conflicts, plus files whose path or contents include the capturing scan's API token, a model proxy token, or a host credential of at least 16 bytes from an environment variable ending in `_API_KEY`, `_TOKEN`, `_AUTH_CONTENT`, `_SECRET`, `_ACCESS_KEY` or `_PASSWORD`. Disclosure bundles and verification workspaces receive the captured bytes with a provenance and checksum manifest.

## import_artifacts

Retains files an external producer shipped beside its findings, today the patches, report bundles and unassociated PoV inputs of an OSS-CRS run imported through `POST /api/v1/import/oss-crs`. An associated PoV goes to [`finding_pocs`](#finding_pocs) instead, and lands here only when that capture refuses it, an earlier capture of the finding does not hold its bytes, or only candidates at another revision than the finding's name it. A file associated with several findings has one row per finding, and a repeat import of the same bytes for the same finding adds no row.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer | Repository the import targeted; rows are deleted with it. Part of the unique identity. |
| finding_id | integer | Finding the producer associated the file with, or `0` when it did not; rows are deleted with that finding. Part of the unique identity. |
| kind | text | `pov`, `patch` or `report`. Part of the unique identity. |
| sha256 | text | Hex SHA-256 of `data`. Part of the unique identity. |
| scan_id | integer | Import scan that first stored the file; no foreign key. |
| path | text | Path of the file inside the imported archive. |
| bytes | integer | Size of `data`. |
| data | blob | Original file bytes, at most 1 MiB. |
| created_at | datetime | |

## finding_verifications

Append-only grading records produced by finding-scoped `verify` scans. The complete rubric report remains immutable in `report`; `status` and `score` are promoted for display and filtering. The finding page derives its current verification result from the newest row rather than overwriting prior runs. Current reports also contain a non-scored control-bypass gate whose IDs and optional resolution-failure reason are checked against the context resolved by the host for that finding, plus typed severity prerequisites used by deterministic calibration rules.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | References `findings.id`; cascade delete. Unique with `scan_id`. |
| scan_id | integer | The verify scan that produced this record. Unique with `finding_id`. |
| status | text | `confirmed`, `fixed`, `inconclusive`, `deferred`, or `not_attempted`. A `not_attempted` result rejects a new, enriched or triaged finding whose `trace`, `boundary` and `validation` are all missing or shorter than 20 characters, when the skill that produced it requires those fields in its schema, since a stub can never be reproduced. Scanner findings (semgrep, bandit, betterleaks) are not affected. |
| score | real, nullable | Fraction of the five rubric criteria that passed, from `0.0` to `1.0`. Null for legacy pre-rubric reports and reports that remain internally inconsistent after repair. |
| report | text | Complete structured JSON report, including the attack-tree goal, evidenced path nodes, reachability verdict, concrete blockers, typed severity prerequisites, three attempts, five scored criteria, and per-control bypass assessments. Reports written before attack-tree, control-bypass or prerequisite support remain readable. |
| created_at | datetime | |

## finding_attack_paths

Append-only release-build assessments produced by finding-scoped `critic` scans. The full attack-path report remains immutable in `report`; the newest row's `production_viability` is projected onto `findings.production_viability` for list filtering and external-reporting gates. An exact `NON_VIABLE` projection blocks the `disclose`, `public-issue`, and `report-upstream` paths, while all other values remain visible for analyst judgment.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | References `findings.id`; cascade delete. Unique with `scan_id`. |
| scan_id | integer | The critic scan that produced this record. Unique with `finding_id`. |
| production_viability | text | `VIABLE`, `NON_VIABLE`, `SAMPLE_OR_TEST`, or `CONDITIONAL_VIABLE`. Moved or missing source cannot by itself justify `NON_VIABLE`. |
| report | text | Complete structured JSON report, including source state, reason, counterevidence, attacker position, preconditions, impact, likelihood, applied adjustments, and facts that would change the result. |
| created_at | datetime | |

## finding_observations

Append-only record of each scan reporting a finding, findings imports included (one row per finding under the import scan). The `findings` row is the analyst's mutable case and keeps the first report's content when a later scan rediscovers the same fingerprint, so this table preserves what every scan itself said (severity, rating, evidence) alongside the model and backend that produced it. Nothing edits a row after its scan finishes. Agreement between rows is never treated as verification. The finding page and `GET /api/findings/{id}/observations` also include the observations of findings merged into this one as duplicates (via `findings.duplicate_of_id`), so merging never discards reviewer evidence. The page shows the newest 20 while the API returns all of them. The `evidence` and text columns are untrusted model output, stored and shown as data.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | References `findings.id`; deleted with the finding. Unique with `scan_id`. |
| scan_id | integer | The scan that reported the finding. Unique with `finding_id`, so parser retries are idempotent. A rewrite from the same scan refreshes the row because the final report supersedes that scan's streamed preview. |
| repository_id | integer | Denormalized from the scan. |
| skill_name | text | Skill the scan ran. |
| backend | text | Backend the scan ran on. |
| model | text | Model id of the scan, or of the finding when an imported bundle carries its producing model. |
| commit | text | Commit the scan inspected, or the finding's own revision when an import carries one (a bundle's per-finding commit, an OSS-CRS candidate's revision). |
| report_finding_id | text | The finding's id inside the scan report, e.g. `F1`. |
| fingerprint | text | Fingerprint the scan computed. |
| title | text | Title as this scan reported it. |
| severity | text | Severity as this scan reported it. |
| confidence | text | `high`, `medium` or `low` as this scan reported it. |
| cwe | text | CWE as this scan reported it. |
| location | text | Primary `file:line` as this scan reported it. |
| reachability | text | `reachable`, `harness_only` or `unclear` as this scan reported it. |
| rule, anchor, instance | text | The identity this scan reported for the finding, kept per scan so its stability across runs can be checked. |
| rating | text | The scan's rating prose. |
| evidence | text | JSON object of the scan's other evidence fields (`locations`, `sinks`, `trace`, `boundary`, `validation`, `reach`, `affected`, `quality_tier`, `prior_art`, `dup_check`). Empty fields are omitted. |
| created_at | datetime | |
| updated_at | datetime | |

## remediation_attempts

Append-only patch attempts produced when a finding-scoped `patch` report passes the host-side applicability gate. `findings.suggested_fix` and `suggested_fix_commit` are only convenient projections of the newest row; this table is the remediation history and is never overwritten by a later proposal.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | References `findings.id`; cascade delete. Unique with `attempt`. |
| patch_scan_id | integer | Scan whose gated report produced this diff. Unique, making parser retries idempotent. |
| attempt | integer | Monotonic number scoped to the finding. |
| patch | text | Exact unified diff that passed the applicability gate. |
| base_commit | text | Exact Git commit against which the patch applies. |
| created_at | datetime | |

## remediation_validations

Append-only root-cause re-attack results. A validation belongs to one immutable patch attempt and stores the complete variant/control report. The current patch status is derived from the newest validation for the newest attempt; only `failed_to_bypass` with at least three distinct valid generated variants and a passing benign control derives `verified_secure`.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | References `findings.id`; cascade delete. |
| remediation_attempt_id | integer FK | Exact `remediation_attempts.id` tested. Unique with `scan_id`. |
| scan_id | integer | Re-attack scan that produced this record. Unique with `remediation_attempt_id`. |
| root_cause_status | text | `failed_to_bypass`, `bypassed_patch`, or `inconclusive`. |
| valid_variants | integer | Number of distinct, valid, newly generated root-cause variants exercised. Prior bypass inputs are replayed but do not satisfy the three-variant minimum. |
| benign_control_passed | boolean | True only when a benign input reaches the original sink without crashing. |
| bypass_input | text | Exact first same-class, same-sink bypass input, otherwise empty. Later patch runs receive prior bypasses as regression inputs. |
| report | text | Complete structured JSON report containing every variant and the benign control. |
| created_at | datetime | |

## finding_communications

External interactions about a finding: emails, GHSA submissions, issue replies, etc.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | Cascade delete. |
| channel | text | `email`, `ghsa`, `issue`, `pr`, `direct`, `registry`. |
| direction | text | `outbound` or `inbound`. |
| actor | text | Other party's name/handle. |
| body | text | |
| offered_help | text | `pr`, `funding`, `adoption`, or empty. |
| at | datetime | When the interaction happened. |
| created_at | datetime | When the row was inserted. |

## disclosure_submissions

Reports sent to outside recipients: VINCE, Akrites and GitHub PVR. A finding can have any number, on one channel or several; a second submission on the same channel needs the analyst to confirm it on the submission page, and the `report-upstream` skill checks for an earlier `ghsa-upstream` reference before filing. Rows are kept out of finding exports because an Akrites receipt grants access to intake status.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | Cascade delete. Indexed with `channel`. |
| channel | text | `vince`, `akrites` or `pvr`. |
| endpoint | text | Where the report was sent. |
| external_id | text | The recipient's identifier: VINCE VRF ID, Akrites receipt or GHSA ID. Empty while a submission is uncertain. |
| url | text | Where the recipient shows the report, when it has a page for it. |
| status | text | `submitted` for VINCE and PVR. Akrites moves through `queued`, `processing` and `done` as intake reports, or `not_found` when intake answers 404 for the receipt. `uncertain` means the request may have been accepted and needs reconciling with the recipient. |
| status_at | datetime | Last status change reported by the recipient. |
| next_poll_at | datetime | When the Akrites poller next checks the status; null once polling has stopped. Indexed. |
| poll_attempts | integer | Status polls so far, which set the backoff. |
| last_error | text | The last submission or poll error. |
| actor | text | `analyst` for the submission pages, the skill name for PVR. |
| request | text | The payload exactly as sent, JSON-encoded: the Akrites report with its attachments, the VINCE form fields and attachment bytes (base64), or the PVR `/reports` body. |
| response | text | The recipient's acceptance response where it carries more than the identifier. |
| created_at | datetime | |
| updated_at | datetime | |

## finding_references

External URLs related to a finding. One URL is one row per finding, enforced by the unique index `idx_finding_ref_url` on `(finding_id, url)`. `AddFindingReference` reuses the existing row for a URL, so a later write carrying non-empty tags or a summary replaces what is stored rather than adding a row. Last non-empty write wins; an empty field on the incoming write leaves the stored one untouched. Whitespace is trimmed off all three fields before the lookup, so the same URL written with stray padding finds the row it already has.

Databases written before the index existed are repaired on the next start: `preMigrate` collapses each `(finding_id, url)` group onto its lowest id, moves any tags and summary that only the removed rows carried onto the survivor, trims stored whitespace, then deletes any row left with no URL at all. It creates the index over what remains in the same transaction, so a failure anywhere in the repair leaves the table exactly as it was rather than short of rows the index was meant to justify removing. The pass is skipped once the index is present.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | Cascade delete. Part of the unique index. |
| url | text | Part of the unique index. Stored trimmed. |
| tags | text | Comma-joined: `issue`, `pr`, `cve`, `ghsa`, `patch`, `advisory`, `discussion`, `article`. |
| summary | text | |
| created_at | datetime | |

## finding_history

Every mutable-field change on a finding, with source attribution.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | Cascade delete. |
| field | text | `severity`, `status`, `cve_id`, etc. |
| old_value | text | |
| new_value | text | |
| source | text | `tool`, `model_suggested`, or `analyst`. |
| by | text | Author for analyst edits, skill name for model_suggested. |
| created_at | datetime | |

## dependencies

Package dependencies discovered by the `dependencies` skill. Replaced wholesale each run.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | |
| name | text | |
| ecosystem | text | PURL type, e.g. `gem`, `npm`, `golang`. Derived from `p_url` (or the source ecosystem string when no PURL was recorded). Indexed. |
| p_url | text | Package URL. |
| requirement | text | Version constraint from the manifest. |
| requirement_unresolved | boolean | True when `requirement` still contains an unresolved manifest expression such as `${project.version}`. |
| requirement_resolution | text | Resolver tag for `requirement`, e.g. `resolved`, `unresolved_property`, `unresolved_env`, `unresolved_parent`, `unresolved_profile_gated`, or `unresolved_missing`. |
| dependency_type | text | Normalised dependency phase: `runtime`, `dev`, `test`, `build`, or an unrecognised source value kept verbatim. |
| manifest_path | text | Which file declared this dependency. |
| manifest_kind | text | `manifest` or `lockfile`. |
| created_at | datetime | |

The UI groups dependencies by name+ecosystem. Lockfile versions are preferred over manifest ranges.

## packages

Registry entries from the `packages` skill. Replaced each run.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | |
| name | text | |
| ecosystem | text | PURL type, derived as in `dependencies`. |
| p_url | text | |
| licenses | text | |
| latest_version | text | |
| versions_count | integer | |
| downloads | integer | |
| dependent_packages | integer | |
| dependent_repos | integer | |
| registry_url | text | |
| latest_release_at | datetime | |
| dependent_packages_url | text | ecosyste.ms API URL for fetching dependents. |
| metadata | text | Full upstream JSON for this package. |
| risk_flags | text | Comma-joined supply-chain hygiene flags from the packages skill: `single_maintainer`, `no_security_policy`, `native_extension`, `stale_release`, `maintainer_domain_expired`. Each flag's evidence sentence stays in the scan report. The flags are advisory and do not move `health`. |
| created_at | datetime | |

## dependents

Top runtime dependents of this repository's packages. Populated by the ecosystems dependents prefetch.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | |
| name | text | |
| ecosystem | text | PURL type, derived as in `dependencies`. |
| p_url | text | |
| repository_url | text | Git URL of the dependent. Used by the import button. |
| downloads | integer | |
| dependent_repos | integer | |
| registry_url | text | |
| latest_version | text | |
| created_at | datetime | |

## finding_dependents

One row per (finding, dependent) pair the `exposure` skill has audited. Status mirrors the CSAF 2.0 product_status buckets so the VEX export streams the value through unchanged. Upserted on each rerun; the unique index on `(finding_id, dependent_id)` prevents duplicates.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| finding_id | integer FK | References `findings.id`. Part of the unique index. |
| dependent_id | integer FK | References `dependents.id`. Part of the unique index. |
| status | text | `known_affected`, `known_not_affected`, `under_investigation`, or `fixed`. |
| justification | text | CSAF VEX flag label. Only valid when status is `known_not_affected`; cleared by the parser otherwise. |
| rationale | text | One-paragraph explanation written by the skill, rendered in the finding page's per-dependent table. |
| scan_id | integer FK | Exposure scan that wrote this row. |
| scan_commit | text | HEAD of the dependent's clone when the verdict was made; lets the operator tell whether a later rescan would still apply. |
| campaign_status | text | Operator-managed migration outreach state: `notified`, `acked`, `migrated`, `declined`, or `silent`. Empty means outreach has not started. |
| campaign_note | text | Operator note about the downstream migration conversation or outcome. |
| campaign_updated_at | datetime | When campaign status or note last changed. Null until outreach is recorded. |
| created_at | datetime | |
| updated_at | datetime | |

## advisories

Known security advisories from the `advisories` skill. Replaced each run.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | |
| uuid | text | advisories.ecosyste.ms identifier. |
| url | text | |
| title | text | |
| description | text | |
| severity | text | `CRITICAL`, `HIGH`, `MODERATE`, `LOW`. Note: uppercase, unlike finding severity. |
| cvss_score | real | 0-10. |
| classification | text | |
| packages | text | Comma-joined affected package names. |
| published_at | datetime | |
| withdrawn_at | datetime | Non-null if the advisory was withdrawn. |
| created_at | datetime | |

## advisory_audits

Fix-audit verdicts from the `advisory-deep-dive` skill: for each published advisory, whether its advertised fix still holds at the audited commit. One row per advisory per run; the newest row per `(repository_id, advisory_uuid)` is authoritative. Keyed by advisory UUID rather than `advisories.id` because the `advisories` skill replaces its rows wholesale each run, which would orphan a foreign key.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | |
| scan_id | integer FK | The `advisory-deep-dive` scan that produced the verdict. |
| advisory_uuid | text | The audited advisory's `advisories.uuid`. |
| status | text | `fixed`, `bypass`, `variant`, or `regressed`. `fixed` backs a public certificate; the others each open one or more findings. |
| evidence | text | Standalone prose describing what was reproduced (or failed to reproduce) and at which commit. Published verbatim in the certificate for `fixed`. |
| finding_ids | text | Comma-joined `findings.id` values this verdict opened. Empty for `fixed`. |
| commit | text | The audited commit, denormalized from the scan. |
| created_at | datetime | |

## maintainers

People who maintain repositories. Populated by the `maintainers` skill. Many-to-many with repositories via `repository_maintainers`. Reports fill missing profile fields; operators can correct them on the maintainer page. Repository activity is stored separately in `maintainer_activities`.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| login | text, unique | GitHub username or equivalent. |
| name | text | |
| email | text | Report-supplied addresses must contain `@` and exclude noreply addresses. Operators can correct the contact address. |
| company | text | |
| avatar_url | text | |
| status | text | Shared profile status: `active`, `inactive`, `unknown`. Used for repository activity until a repository-scoped scan records its own status. |
| notes | text | Role and evidence from reports, or operator notes. |
| created_at | datetime | |
| updated_at | datetime | |

## repository_maintainers

Join table. No extra columns.

| Column | Type | Notes |
|--------|------|-------|
| maintainer_id | integer FK | |
| repository_id | integer FK | |

## maintainer_activities

Latest reported activity for each repository-maintainer pair. Repository pages, health assessments, API responses and reports use this status without changing the shared profile. New scans can refresh `active` and `inactive`; missing or unrecognized statuses record `unknown` when no activity exists and leave prior activity unchanged otherwise. Existing links keep the shared status until a scan records repository activity. Migration creates an empty table without backfilling records.

| Column | Type | Notes |
|--------|------|-------|
| repository_id | integer FK, composite PK | Deleting the repository removes its activity records. |
| maintainer_id | integer FK, composite PK, indexed | Deleting the maintainer removes their activity records. |
| status | text | `active`, `inactive` or `unknown`. |

## subprojects

Monorepo subpaths discovered by the `subprojects` skill.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | |
| path | text, not null | Sub-folder relative to repo root. The root itself is represented by absence of a row, not an empty path. |
| name | text | Short human label; falls back to the last path segment. |
| kind | text | Detected flavour: `go-module`, `npm-workspace`, `python-package`, `rust-crate`, `composer-package`, `monorepo-root`, etc. Free-form. |
| description | text | |
| created_at | datetime | |
| updated_at | datetime | |

## compliance_controls

One row per OpenSSF Baseline control from the latest `compliance` run. The repository's set is replaced wholesale on each run, and `repositories.baseline_level` is derived from it in the same transaction.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | |
| scan_id | integer FK | The `compliance` scan that wrote the row. |
| control_id | text, not null | Baseline identifier, e.g. `OSPS-AC-01.01`. The category is the second segment (`AC`, `BR`, `DO`, `GV`, `LE`, `QA`, `SA`, `VM`). |
| level | integer | Baseline maturity level the control belongs to: 1, 2 or 3. |
| status | text | `PASS`, `FAIL`, `WARN`, `NA`, `ERROR` or `PENDING_LLM`. `NA` is left out of the level computation; every other non-`PASS` status blocks the level. `PENDING_LLM` means darnit deferred the control to LLM analysis and the agent left it unresolved. |
| details | text | The verdict's rationale, from darnit or from the agent. |
| source | text | `darnit` when the verdict is the tool's own, `agent` when the scan's model resolved a control darnit had deferred or could not verify. |
| created_at | datetime | |

## sbom_uploads

User-uploaded CycloneDX or SPDX documents. Packages are replaced wholesale on re-upload (cascade delete) but resolved repository rows survive so prior scan results stay attached.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| name | text | Display name for the upload. |
| filename | text | Original filename. |
| format | text | `CycloneDX` or `SPDX`. |
| spec_version | text | e.g. `1.5`. |
| raw | blob | The original document bytes. |
| package_count | integer | Denormalised count of components. |
| import_pending | boolean | True for a newly parsed upload until the operator confirms repository resolution. Legacy and confirmed uploads are false. |
| created_at | datetime | |
| updated_at | datetime | |

## sbom_packages

One component from an uploaded SBOM. `repository_id` is set asynchronously once the PURL resolves to a source repo.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| sbom_upload_id | integer FK | Cascade delete. |
| name | text | |
| version | text | |
| p_url | text | Package URL. Indexed. |
| ecosystem | text | |
| license | text | |
| scope | text | `direct`, `transitive`, or empty when the document had no dependency graph. |
| repository_id | integer FK, nullable | Set once resolved. References `repositories.id`. |
| resolve_error | text | Error message if PURL resolution failed. |
| created_at | datetime | |

## cnas

CVE Numbering Authorities from the public cve.org partner list. Used by the `cna-match` skill to route disclosures.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| short_name | text, unique | e.g. `GitHub_M`. |
| cna_id | text | cve.org CNA identifier. |
| organization | text | Full org name. |
| scope | text | Free-text coverage description as published. |
| email | text | Security contact email. |
| contact_url | text | |
| policy_url | text | |
| advisory_url | text | |
| root | text | Root CNA if this is a sub-CNA. |
| types | text | |
| country | text | |
| metadata | text | Full upstream JSON. |
| fetched_at | datetime | When the CNA list was last refreshed. |
| created_at | datetime | |
| updated_at | datetime | |

## conversations

Persisted chat sessions. Each is a conversation with the agent about a repository or, when `finding_id` is set, one of its findings. The agent runs against a copy of the clone (taken from the shared per-URL cache on the first turn and reused afterwards, so the whole conversation reasons about one revision) plus a snapshot of the repository's findings. It is told to only read and search; on the claude harness that is also enforced with `--allowedTools Read,Grep,Glob`, on codex and opencode the container is the enforcement boundary, exactly as for scans. `session_id`/`backend` let a follow-up turn resume the harness conversation with full history via `--resume`; when that session is gone the turn restarts fresh with the transcript replayed into the prompt. Each turn also stages the analyst's message and the full transcript as `scrutineer-chat-message.md` and `scrutineer-chat-transcript.md` in the workspace root, beside the snapshot and outside `./src`. The prompt is one command-line argument, so a message over 8 KiB is passed as a pointer to its staged copy instead of being cut. Older turns left out of the inline replay stay readable in the transcript file. The prompt says when it leaves anything out. Browser-only surface (chat tabs on the repository and finding pages); not exposed on the scan-token or `/v1` API.

A conversation is deleted from its own page (`POST /conversations/{id}/delete`) or with its repository. Either path drops the `chat_messages` rows explicitly and reclaims the on-disk workspace (the clone copy plus the harness state dir) after the commit. The per-conversation delete is refused while a turn is in flight, since the agent is still reading the clone it would remove.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer FK | A finding-scoped conversation still carries the finding's repository so repo cleanup reaches it; the repository-delete handler removes the rows explicitly. |
| finding_id | integer, nullable | Set for a per-finding chat; null for a repo-wide chat. No FK: the row is reached through `repository_id` on cleanup. |
| title | text | One-line label derived from the first user message. |
| model | text | Model the turns run under, snapshotted at creation. |
| backend | text | Harness that owns `session_id` (e.g. `claude`); a turn only reuses the id while the running harness matches. |
| session_id | text | Harness session the last turn belonged to; the next turn resumes it. Empty until the first turn completes. |
| created_at | datetime | |
| updated_at | datetime | Bumped on each new message so recency ordering reflects the latest turn. |

## chat_messages

One turn in a `conversations` row: a user prompt or the assistant's reply.

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| conversation_id | integer FK | Cascade delete. |
| role | text | `user` or `assistant`. |
| content | text | Rendered message text; for an assistant message, the accumulated streamed response. |
| created_at | datetime | |

## interchange_records

Federation records imported from peer feeds by the import sync, stored verbatim so re-validating or re-applying one never depends on how the running version of scrutineer happened to interpret it. Unique per `(feed, predicate_type, subject_digest)`: a peer refreshing a record replaces its own row, while two peers publishing conflicting verdicts for the same subject each keep theirs instead of one silently winning. Nothing this instance publishes is stored here; the export sync derives every outgoing record from `repositories` and `advisory_audits` on each run. See [interchange.md](interchange.md).

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| feed | text | The peer feed's git remote, part of the unique key. |
| predicate_type | text | The record's in-toto `predicateType`, e.g. `.../interchange/optout/v1`. |
| subject_digest | text | The record's subject sha256: the salted finding hash for a `claim`, sha256 of the canonical repository URL for an `optout` or `route`, sha256 of repository plus advisory id for a `certificate`. |
| record | text | The raw in-toto statement as published. |
| applied_at | datetime | When the import last acted on this record, or established there was nothing local to act on. Null re-opens it on the next pass, and a changed `record` clears it, so a peer's correction is re-applied and an `optout` published before its repository was imported here still lands once that repository exists. An unchanged record keeps its stamp, which is what stops the hourly pass reinstating what an operator deliberately cleared. |
| applied_repository_id | integer | The `repositories` row `applied_at` was written against, 0 for the kinds that act on nothing local (`certificate`, `claim`). Deleting that repository clears both columns, so a still-standing `optout` lands again on the row a re-added repository gets instead of staying closed against a row that no longer exists. |
| received_at | datetime | When the import sync last read this record. |

## candidate_assessments

Operator verdicts, recorded from the comparison on a candidate scan's page (`POST /experiments/assessments`), on fingerprints a candidate scan reported that match no finding row of the repository, so a candidate-only result can count as confirmed or as a false positive when candidates are compared with their baselines. A fingerprint that matches a finding takes its verdict from that finding's `finding_reviews` and `finding_verifications` instead. Rows are unique per `(repository_id, fingerprint)`, so a later candidate or retry reporting the same fingerprint reuses the verdict. They never become `finding_reviews` rows and never feed skill feedback or its promotion into the threat model. Deleting the repository deletes them. See [candidate-experiments.md](candidate-experiments.md).

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| repository_id | integer | Repository the fingerprint belongs to, part of the unique key. |
| fingerprint | text | Finding fingerprint parsed from the candidate's report, part of the unique key. |
| verdict | text | `true_positive`, `false_positive` or `uncertain`. Only the first two count in comparisons. |
| note | text | Optional free-text justification. |
| by | text | Optional free-text operator label, not an authenticated identity. |
| scan_id | integer | Candidate scan the verdict was made from. Informational only. |
| created_at | datetime | |
| updated_at | datetime | When the verdict was last replaced. |

## candidate_decisions

Append-only operator decisions on an experiment's configuration, recorded from the Experiments page (`POST /experiments/decisions`), so the latest row per configuration is the standing decision. Only the experiment's current configuration can be decided. Adopting an experiment that changed only the model sets that model on its skill (`skills.model`, bumping `skills.version`) in the same transaction as the row, and any other adopt changes nothing and records what is left to the operator. Rejecting changes nothing. They are not tied to a repository, so deleting one leaves them. See [candidate-experiments.md](candidate-experiments.md#adopting-a-configuration).

| Column | Type | Notes |
|--------|------|-------|
| id | integer PK | |
| experiment | text | Name of the `candidate_experiments` entry. |
| config_sha256 | text | The experiment fingerprint decided on, as on the candidates' `candidate_config_sha256`. |
| decision | text | `adopt` or `reject`. |
| applied | text | What an adopt changed or left to the operator, e.g. `sets the security-deep-dive model to claude-opus-5`. Empty on a reject. |
| created_at | datetime | |

## goqite

Job queue managed by the goqite library. Not accessed directly by application code except through the queue package.

| Column | Type | Notes |
|--------|------|-------|
| id | text PK | Random hex, e.g. `m_81b1ef...`. |
| created | text | ISO 8601. |
| updated | text | ISO 8601, auto-updated by trigger. |
| queue | text | Always `scans`. |
| body | blob | Gob-encoded `{Name, Message}` where Message is JSON `{"scan_id": N}`. |
| timeout | text | Visibility timeout. Extended while a job runs. |
| received | integer | Delivery count. Max 3 before dead-lettering. |
| priority | integer | Higher = delivered first. Skill scans use `PrioScan=0`; `PrioFastTool=8` and `PrioMetadata=10` remain defined but are not used by the default pipeline. |
