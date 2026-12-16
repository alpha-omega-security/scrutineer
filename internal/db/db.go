// Package db holds GORM setup and the persistent models.
//
// SQLite is the default backend; PostgreSQL is selected via the database
// block in the config file (see OpenBackend). The GORM models are shared
// across both dialects, and the handful of dialect-specific SQL sites
// branch on gdb.Dialector.Name() ("sqlite" vs "postgres"). SQLite-only
// operations (VACUUM INTO backups, PRAGMA-based introspection) are guarded
// so they never run against PostgreSQL.
package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Dialect names a supported database backend. It matches both the config
// file's driver value and the string gorm's Dialector.Name() reports, so
// callers can compare gdb.Dialector.Name() against these constants.
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
)

// Options selects and locates the backend OpenBackend connects to. For
// SQLite, DSN is the database file path (an in-memory DSN in tests); for
// PostgreSQL it is a pgx/libpq connection string or URL.
type Options struct {
	Dialect Dialect
	DSN     string
}

// Repository origins record how a row was added.
const (
	RepositoryOriginUser       = "user"
	RepositoryOriginDependency = "dependency"
)

type Repository struct {
	ID   uint   `gorm:"primarykey"`
	URL  string `gorm:"uniqueIndex;not null"`
	Name string `gorm:"index;not null"`

	// Populated by the metadata job. Metadata holds the full ecosyste.ms
	// JSON payload; the scalar columns are the subset we filter or display
	// on, promoted so they can be queried without unpacking the blob.
	FullName      string
	Owner         string
	Description   string
	DefaultBranch string
	Languages     string
	License       string
	Stars         int `gorm:"index"`
	Forks         int
	Archived      bool
	PushedAt      *time.Time
	HTMLURL       string
	IconURL       string
	Metadata      string `gorm:"type:text"`
	FetchedAt     *time.Time

	// Ecosystems* hold raw ecosyste.ms payloads pre-fetched server-side so
	// metadata/packages/advisories/maintainers skills can read
	// a known URL from the API instead of issuing a WebFetch and carrying the
	// payload across every turn. Each Data column mirrors the Metadata
	// blob pattern above; the paired FetchedAt drives the per-source TTL
	// refresh. Empty Data means "never fetched" (skills fall back to WebFetch).
	EcosystemsRepoData            string `gorm:"type:text"`
	EcosystemsRepoFetchedAt       *time.Time
	EcosystemsPackagesData        string `gorm:"type:text"`
	EcosystemsPackagesFetchedAt   *time.Time
	EcosystemsAdvisoriesData      string `gorm:"type:text"`
	EcosystemsAdvisoriesFetchedAt *time.Time
	EcosystemsCommitsData         string `gorm:"type:text"`
	EcosystemsCommitsFetchedAt    *time.Time
	EcosystemsIssuesData          string `gorm:"type:text"`
	EcosystemsIssuesFetchedAt     *time.Time
	EcosystemsDependentsData      string `gorm:"type:text"`
	EcosystemsDependentsFetchedAt *time.Time

	// DisclosureChannel is the preferred vector for reporting a
	// vulnerability in this repo — an email, GHSA URL, registry owner
	// handle, or SECURITY.md URL. Written by the maintainers skill from
	// SECURITY.md / CODEOWNERS / registry data; the analyst can overwrite
	// it from the repo page.
	DisclosureChannel string
	// DisclosureChannelAt is when DisclosureChannel last changed. It is the
	// verified_at of the interchange route record, so it only moves on a
	// real change: bumping it on every maintainers re-run would rewrite the
	// record and churn the public feed with no new information.
	DisclosureChannelAt *time.Time

	// FederationOptOutAt records that this repository's maintainer asked
	// federated instances to neither scan it nor contact them about it.
	// Non-null blocks new scans, keeps the repository out of every other
	// feed record, and publishes an optout record on the public feed.
	// FederationOptOutReason is the optional reason that travels with it.
	FederationOptOutAt     *time.Time
	FederationOptOutReason string

	// Posture is the disclosure-readiness tier assigned by the posture
	// skill: "ready", "partial", or "unprepared". PostureSummary is the
	// one-line explanation that goes with it. Both are advisory only and
	// are overwritten on each posture run.
	Posture        string `gorm:"index"`
	PostureSummary string

	// BaselineLevel is the highest OpenSSF Baseline level (1-3) whose
	// applicable controls all passed on the latest compliance run, 0 when
	// none did or the skill has not run. Overwritten on each compliance run.
	BaselineLevel int

	// Health is the evidence-based maintenance classification: active, stale,
	// abandoned, or zombie. Empty means there is not yet enough evidence to
	// make a classification.
	Health RepositoryHealth `gorm:"index"`

	// Fork is the full_name (owner/name) of this repository's private
	// staging repo inside the configured fork_org. Written by the fork
	// skill so later runs and the UI can find it without re-resolving the
	// name. Named `Fork` for legacy reasons; semantically a staging repo,
	// not a GitHub fork relationship.
	Fork string

	// CloneError is set when the last clone/fetch attempt failed (repo
	// deleted, made private, wrong URL). Non-empty means the repo is
	// currently unreachable. A ref missing on a remote that answers does
	// not set it. Cleared on next successful clone.
	CloneError string

	// DiskBytes caches the on-disk size of the persistent clone cache so
	// the repo list can render the disk-usage badge from a column instead
	// of walking each repo's cache directory per row on every render
	// (#126). Refreshed by the worker when a scan finishes and backfilled
	// once at startup; 0 for local repos (no managed clone) and for remote
	// repos not scanned since the column was added.
	DiskBytes int64

	// ThreatModel is the operator's working-copy threat-model JSON for
	// this repository. When non-empty the worker writes it to
	// ./threat_model.json in every skill workspace, and security-deep-dive
	// loads that file in preference to the latest threat-model scan
	// (#249). Seeded from a threat-model scan's report and edited via the
	// workbench tab; empty means no override.
	ThreatModel string `gorm:"type:text"`

	// ScanConfig is analyst-authored YAML that narrows and explains the
	// repository's security review. The worker validates and stages it as
	// scrutineer.scan_config in every skill workspace.
	ScanConfig string `gorm:"type:text"`

	// ScanSchedule drives recurring scans: "daily", "weekly", or a
	// cron expression. Empty inherits the global scan_schedule setting;
	// "off" disables scheduling even when a global default is set.
	ScanSchedule string
	// Origin is user for a repository a person added and dependency for one SBOM resolution added.
	Origin string `gorm:"index;not null;default:user"`
	// UpstreamURL, when set, names the upstream this repository is a
	// pushed staging copy of (no forge fork relationship). The scheduler
	// force-syncs the repository from it (a mirror push that overwrites
	// local-only commits) before the new-commit check.
	UpstreamURL string
	// NextScheduledScanAt is scheduler bookkeeping: when the next
	// scheduled run is due. Null means "recompute on the next tick";
	// schedule edits reset it rather than computing inline.
	NextScheduledScanAt *time.Time `gorm:"index"`

	CreatedAt time.Time
	// UpdatedAt drives the repository list's default newest-first order. Keep
	// it indexed so SQLite can find the first page without scanning through
	// every repository's large cache columns and building a temporary sort.
	UpdatedAt time.Time `gorm:"index"`

	Scans            []Scan            `gorm:"constraint:OnDelete:CASCADE"`
	ExpectedFindings []ExpectedFinding `gorm:"constraint:OnDelete:CASCADE"`
	Maintainers      []Maintainer      `gorm:"many2many:repository_maintainers"`
}

// IsLocal reports whether this Repository points at a directory on disk
// (file://<abs-path>) rather than a remote git URL. Used by the worker
// to skip the clone step and by the enqueue path to filter out skills
// that require a forge.
func (r Repository) IsLocal() bool { return strings.HasPrefix(r.URL, "file://") }

// LocalPath returns the filesystem path encoded in a local Repository's
// URL. Empty for remote repos.
func (r Repository) LocalPath() string {
	if !r.IsLocal() {
		return ""
	}
	return strings.TrimPrefix(r.URL, "file://")
}

type ScanStatus string

const (
	ScanQueued  ScanStatus = "queued"
	ScanRunning ScanStatus = "running"
	ScanPaused  ScanStatus = "paused"
	ScanDone    ScanStatus = "done"
	ScanFailed  ScanStatus = "failed"
	// ScanSkipped records a scheduled scan the scheduler decided not to run
	// (remote HEAD unchanged, a scan already in flight, ...). The row never
	// enters the queue; Error carries the reason so the scans list shows
	// why nothing ran.
	ScanSkipped   ScanStatus = "skipped"
	ScanCancelled ScanStatus = "cancelled"
)

const (
	ScanRescanModeFull = "full"
	ScanRescanModeDiff = "diff"
)

// Scan is one execution of a job against a repository. Kind names the job
// ("claude", later "semgrep", "brief", "git-pkgs"). Report holds whatever
// the job considers its primary artefact; Log holds the streamed transcript
// so you can see what happened while it ran.
type Scan struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`
	Repository   Repository

	Kind   string     `gorm:"index;not null"`
	Status ScanStatus `gorm:"index;not null"`
	Model  string
	// Effort is the claude `--effort` level snapshotted from the runtime
	// setting (or, on a retry, the source scan) at enqueue, so each scan
	// records the effort it ran at. Empty on rows created before the
	// column existed; the runner falls back to its configured default then.
	Effort string

	// SkillID/SkillVersion are set when Kind is "skill": they pin which
	// skill row and which version of it produced this scan. SkillName is
	// the skill name at time of run so old scans remain readable even if
	// the skill is deleted. APIToken is a random bearer generated per-run
	// so skills can call back into scrutineer's HTTP API from inside the
	// workspace; it is cleared when the scan reaches a terminal state.
	SkillID            *uint `gorm:"index"`
	SkillVersion       int
	SkillSchemaVersion int
	SkillName          string `gorm:"index"`
	// FindingID is set when a scan is finding-scoped (verify, patch,
	// disclose). Skills read it from context.json to know which finding
	// they are acting on.
	FindingID *uint `gorm:"index"`
	// DependentID is set on exposure scans: the Dependent the skill is
	// auditing for reachability of the upstream finding. The scan's
	// Repository remains the library; ./src is staged from the
	// dependent's repo URL via the dependent-clone cache.
	DependentID *uint `gorm:"index"`
	// BaselineScanID is set on a fix-validation scan (see validate_fix.go):
	// it re-runs a finding's producing skill against a candidate fix ref,
	// then records in its Report how the baseline scan's findings fared
	// (resolved/surviving/new) alongside the finding-scoped verify verdicts.
	// The pointer both marks the scan as a validation anchor — so the auto
	// triage funnel skips it — and pins the baseline scan it diffs against.
	// Nil on every ordinary scan.
	BaselineScanID *uint `gorm:"index"`
	// RemediationAttemptID pins a re-attack scan to the immutable patch
	// attempt it validates. Reading Finding.SuggestedFix when the worker starts
	// would race with a newer patch run and could validate the wrong diff.
	RemediationAttemptID *uint  `gorm:"index"`
	APIToken             string `gorm:"index"`

	// StatusPriority is a denormalised sort key so the scans index can use
	// an index instead of evaluating a CASE on every row. 0 = running,
	// 1 = queued, 2 = everything else. Set by StatusPriorityFor().
	StatusPriority int

	// Ref is the git ref (branch, tag, commit) to checkout after cloning.
	// Empty means the repository's default branch (origin/HEAD).
	Ref string

	// SkillsRepoSHA pins which commit of the -skills-repo produced this
	// scan. Resolved once at startup and stamped on every Scan row so two
	// runs a week apart can be told apart even if the upstream branch has
	// moved. Empty when -skills-repo is unset or when the scan kind does
	// not run a remote skill (e.g. "import").
	SkillsRepoSHA string

	// SubPath scopes the scan's code analysis to a sub-folder within the
	// clone (e.g. airflow-core inside apache/airflow). Empty means the
	// repo root. Finding-producing / code-analysis skills honour this through
	// scrutineer.scan_subpath in context.json; repo-wide projection skills
	// (those whose output populates repository-level rows, e.g.
	// packages/advisories/dependencies/maintainers/repo-overview) ignore it and
	// always describe the whole repository.
	SubPath string `gorm:"index"`

	// ScopeMode overrides the instance-default subproject staging mode for
	// this scan: "hard" stages only SubPath's sub-folder into the workspace
	// (so the agent, build, and findings are confined to the sub-package),
	// "soft" stages the whole clone with SubPath as an advisory focus hint.
	// Empty inherits the configured default (config.SubprojectScope).
	// Persisted so a retry reproduces the mode even if the instance default
	// changed, and rewritten to "soft" by the automatic whole-tree fallback
	// when a hard-scoped scan's isolated dependency resolution fails. Ignored
	// when SubPath is empty (a root scan is neither hard nor soft).
	ScopeMode string `gorm:"index"`

	// ScanGroup ties together a cohort of deep-dive scans launched as one
	// parallel batch (Scan-all-subprojects, or a single New-scan run), so an
	// in-flight audit skill can list its siblings' findings via
	// /repositories/{id}/findings?scan_group=... and avoid re-filing a bug a
	// sibling already reported before the dedup judge runs. Empty on
	// scans that were not launched as part of such a batch.
	ScanGroup string `gorm:"index"`

	// FocusArea is the normalized JSON focus-area payload for an audit split
	// out of a repository scan configuration. Empty means the scan covers its
	// normal repository or subproject scope. It is stored on the scan so queued
	// work remains reproducible if the repository configuration changes.
	FocusArea string `gorm:"type:text"`

	// TriageScanID identifies the triage invocation that requested this scan.
	// ExplorationMode is empty for planned audits. ExplorationPath records the
	// source directory selected for a random dig or adversarial sweep.
	TriageScanID    *uint `gorm:"index"`
	ExplorationMode string
	ExplorationPath string

	// CandidateExperiment names the candidate_experiments entry this row
	// trials. Written once at INSERT by enqueueSkillWith, never from a request
	// body, form value, context.json or report.
	CandidateExperiment string `gorm:"<-:create;uniqueIndex:idx_scans_candidate_root,priority:2"`
	// CandidateOfScanID is the production scan this candidate is compared
	// against. Non-nil marks a candidate, and every production write path
	// refuses the row. Distinct from BaselineScanID (fix-validation anchor)
	// and from the API's baseline_scan_id (DiffBaseScanID). The unique index
	// allows one root candidate per baseline and experiment, while retries
	// carry a ParentScanID and fall outside it.
	CandidateOfScanID *uint `gorm:"<-:create;index;uniqueIndex:idx_scans_candidate_root,priority:1,where:candidate_of_scan_id IS NOT NULL AND parent_scan_id IS NULL"`
	// CandidateConfigSHA256 is the experiment fingerprint at enqueue. Dispatch
	// cancels the row when the live config no longer matches.
	CandidateConfigSHA256 string `gorm:"<-:create"`
	// StagedThreatModelSHA256 digests the threat_model.json bytes actually
	// staged (after promotion filtering). Empty when none was staged.
	StagedThreatModelSHA256 string

	// RescanMode records the actual coverage mode for this scan. Empty and
	// "full" mean ordinary full coverage. "diff" means the worker staged a
	// baseline diff and skills should not claim coverage over untouched code.
	// A requested diff scan can fall back to full coverage; Coverage records
	// why.
	RescanMode string `gorm:"index"`
	// DiffBaseScanID/DiffBaseCommit identify the baseline used for a diff
	// rescan. The commit is denormalized so the scan remains understandable
	// even if the baseline scan row is later deleted.
	DiffBaseScanID *uint `gorm:"index"`
	DiffBaseCommit string
	// DiffThreatModelScanID points at the prior threat-model report staged as
	// old_threat_model.json for a diff threat-model scan, when available.
	DiffThreatModelScanID *uint `gorm:"index"`
	// DiffStats and Coverage are JSON blobs. DiffStats describes changed
	// files/counts; Coverage is the internal/coverage.Record describing what
	// this scan did or did not reach, including automatic fallback reasons.
	DiffStats string `gorm:"type:text"`
	Coverage  string `gorm:"type:text"`
	// Completeness is Coverage's completeness verdict lifted out into its own
	// indexed column so the scans list can filter on it without decoding the
	// record. "complete" / "partial" / "unknown"; empty on rows written
	// before the typed contract. It is derived by the worker from receipt
	// reconciliation, never copied from a skill's own claim.
	Completeness string `gorm:"index"`

	// Profile is the runner profile that ran (or was overridden to run)
	// this scan. Empty means the default runner image; non-empty names
	// a docker/profiles/<name>/ entry. Persisted so retries reuse the
	// operator's override and the UI can show the chosen ecosystem.
	Profile string `gorm:"index"`
	// EgressPolicy is the scan_egress_policies name the operator picked for
	// this scan. Empty when the scan has none. Set only from the operator UI
	// and carried on retry, never from the skill API or a follow-up hook.
	EgressPolicy string

	// Backend is the harness (agent CLI) that ran this scan — the -backend
	// value, e.g. "claude" or "codex". Stamped by the worker so a retry
	// after switching -backend can drop the recorded SessionID rather than
	// pass one harness's session/thread id to another's resume command.
	// Empty on rows that predate the column or never reached the runner.
	Backend string `gorm:"index"`
	// BackendVersion is the version the agent CLI reported for this run.
	// Empty when it could not be read or the row predates the column.
	BackendVersion string
	// Provider is the model id prefix selected by OpenCode. RunnerImage is the
	// base image the scan ran on, before any language profile, and
	// RunnerImageDigest is its resolved content digest or local image id. They
	// make runs reproducible when an image tag moves.
	Provider          string `gorm:"index"`
	RunnerImage       string
	RunnerImageDigest string

	// SessionID is the harness session this scan's run belongs to,
	// captured from the harness's own event stream. Its meaning depends
	// on Backend (a claude session id, a codex thread id, ...). It is
	// written as soon as the session event arrives (before the run
	// finishes) so it survives a crash, and cleared once the scan reaches
	// ordinary "done" so a deliberate re-run from the UI starts a fresh
	// conversation. A retry of a failed or max-turns-hit scan carries
	// this value forward so the harness can resume the same conversation
	// instead of restarting from turn 0.
	SessionID string
	// MaxTurnsHit marks scans that completed with partial output because
	// claude-code hit --max-turns. They stay status=done because the
	// partial report is real output, but keep SessionID so Retry can resume.
	MaxTurnsHit bool `gorm:"not null;default:false"`
	// MaxCostUSD is the optional per-scan spend cap in USD. 0 means no cap.
	MaxCostUSD float64
	// CostCapped marks scans that completed with partial output because the
	// running cost estimate reached MaxCostUSD. They stay status=done because
	// the partial report is real output, but keep SessionID so Retry can resume.
	CostCapped bool `gorm:"not null;default:false"`
	// ResumedFromScanID points at the lineage-root scan whose harness
	// session and workspace a retry reuses. Nil on a fresh scan. Harness
	// session stores are keyed by working directory, so a resuming run
	// must execute in the same per-scan workspace path as the original;
	// this pins that path across the whole retry chain. Always the root of the lineage,
	// not the immediate parent, so N retries deep still resolve to one
	// workspace.
	ResumedFromScanID *uint `gorm:"index"`

	// ParentScanID points at the scan this one was enqueued as a rerun of:
	// the *immediate* parent, so a chain of reruns can be walked one hop at
	// a time and each hop's Recipe diffed against its parent's. Nil on a
	// fresh scan. Deliberately separate from ResumedFromScanID, which is
	// pinned to the lineage root because it addresses a workspace, and
	// which is only set when the retry actually resumes a harness session
	// — a retry of a done or cancelled scan has a parent but no session.
	ParentScanID *uint `gorm:"index"`
	// FallbackFromScanID identifies the failed threat-model that triggered an unscoped audit.
	FallbackFromScanID *uint
	// VerificationFeedback is operator guidance snapshotted for this verify run.
	// It is not a verdict and is never copied into the finding's reproduction.
	VerificationFeedback string `gorm:"type:text"`

	// Recipe is an immutable JSON snapshot (worker.ScanRecipe) of the
	// inputs the worker was handed, written once inside the transaction
	// that claims the scan and never updated. The columns it duplicates are
	// mutable and some are backfilled later, so they record what the row
	// looks like now rather than what the worker started from; the recipe
	// also digests the Repository threat model and scan config in effect at
	// claim time, which nothing else records. Empty on rows claimed before
	// the column existed.
	//
	// The write-once guarantee is enforced in SQL, not just by writing it
	// at claim: a paused scan returns to `queued` on the same row (operator
	// resume, bulk resume, and the account-pause auto-resume), so the claim
	// itself can run more than once per row.
	Recipe string `gorm:"type:text"`

	Commit     string
	StartedAt  *time.Time
	FinishedAt *time.Time
	CostUSD    float64
	// SessionCostUSD is the highest reported cumulative cost of the harness session.
	SessionCostUSD float64 `gorm:"not null;default:0"`
	Turns          int
	// Token usage from the claude-code result event. CacheWriteTokens is
	// cache_creation_input_tokens; CacheReadTokens is
	// cache_read_input_tokens. AutoMigrate adds these as zero-default
	// integer columns on existing databases.
	InputTokens      int
	OutputTokens     int
	CacheReadTokens  int
	CacheWriteTokens int

	Prompt string
	Report string
	// RefusalAudit is the structured follow-up from security-deep-dive after
	// its primary report. It records analysis the agent declined or only
	// partially completed, without changing the primary report artifact.
	RefusalAudit string `gorm:"type:text"`
	// RefusalAuditWarning is denormalized from RefusalAudit so scan lists can
	// flag incomplete coverage without parsing JSON while rendering.
	RefusalAuditWarning bool `gorm:"not null;default:false"`
	Log                 string
	Error               string
	// PausedUntil is set for model-account pauses with a known reset time.
	// Nil means a manual pause or an account pause without a reported reset.
	PausedUntil *time.Time `gorm:"index"`

	// ImportPayload carries an uploaded ingest report or a host-generated
	// reflection transcript snapshot. The worker stages these immutable input
	// bytes at import/report before the skill starts. Empty for other scans.
	ImportPayload []byte

	FindingsCount int
	Findings      []Finding `gorm:"constraint:OnDelete:CASCADE"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// Resumable reports whether a retry can reuse this scan's harness session and
// workspace state. Failed scans and partial successful scans that exhausted
// their turn budget are resumable only when the harness recorded a session.
func (s Scan) Resumable() bool {
	if s.SessionID == "" {
		return false
	}
	return s.Status == ScanFailed || (s.Status == ScanDone && (s.MaxTurnsHit || s.CostCapped))
}

// Package is one registry entry from packages.ecosyste.ms linked to this repo.
type Package struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`
	Repository   Repository

	// SubprojectID links this published package to the monorepo sub-package
	// it is built from, matched by manifest name during the attribution
	// reconcile. Nil means repo-level: a single-package repo, a package that
	// matched no subproject, or monorepo attribution disabled. Recomputed on
	// each packages/subprojects run, so it never needs to survive a wholesale
	// row replace.
	SubprojectID *uint `gorm:"index"`

	Name                 string
	Ecosystem            string `gorm:"index"`
	PURL                 string
	Licenses             string
	LatestVersion        string
	VersionsCount        int
	Downloads            int64 `gorm:"index"`
	DependentPackages    int
	DependentRepos       int `gorm:"index"`
	RegistryURL          string
	LatestReleaseAt      *time.Time
	DependentPackagesURL string
	Metadata             string `gorm:"type:text"`
	// RiskFlags is the comma-joined set of supply-chain hygiene warnings the
	// packages skill reported for this package: single_maintainer,
	// no_security_policy, native_extension, stale_release,
	// maintainer_domain_expired. The ids are validated and canonically
	// ordered on write, so a stored value only ever names known flags. Each
	// flag's evidence sentence stays in the scan report; promoting only the
	// ids keeps the health summary and the package page free of JSON decoding.
	RiskFlags string

	CreatedAt time.Time
}

type PackageAlternativeKind string

const (
	PackageAlternativeFork       PackageAlternativeKind = "fork"
	PackageAlternativeSuccessor  PackageAlternativeKind = "successor"
	PackageAlternativeEquivalent PackageAlternativeKind = "equivalent"
)

// PackageAlternative records a migration target for a repository's package.
// It is operator-curated: the source repo may be abandoned or zombie, while
// the alternative PURL points at a maintained fork, successor, or equivalent.
type PackageAlternative struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null;uniqueIndex:idx_repo_alt_purl_kind"`
	Repository   Repository

	PURL string                 `gorm:"not null;uniqueIndex:idx_repo_alt_purl_kind"`
	Kind PackageAlternativeKind `gorm:"index;not null;uniqueIndex:idx_repo_alt_purl_kind"`
	Note string

	CreatedAt time.Time
	UpdatedAt time.Time
}

type MaintainerStatus string

const (
	MaintainerActive   MaintainerStatus = "active"
	MaintainerInactive MaintainerStatus = "inactive"
	MaintainerUnknown  MaintainerStatus = "unknown"
)

// Maintainer is a person who maintains one or more repositories. The centre
// of the disclosure CRM: findings batch into conversations per maintainer,
// not per repo.
type Maintainer struct {
	ID        uint   `gorm:"primarykey"`
	Login     string `gorm:"uniqueIndex;not null"` // github username or equivalent
	Name      string
	Email     string
	Company   string
	AvatarURL string
	Status    MaintainerStatus `gorm:"index;default:unknown"`
	Notes     string

	// DoNotContact suppresses this maintainer from disclosure routing.
	// Toggled per-maintainer from the UI. The analyst sets it when the
	// maintainer has asked not to be contacted, or when evidence says
	// routing through them is known to leak. Reports and disclosure
	// drafts omit them when true.
	DoNotContact bool `gorm:"index"`

	Repositories []Repository `gorm:"many2many:repository_maintainers"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

type FindingLifecycle string

const (
	FindingNew          FindingLifecycle = "new"
	FindingEnriched     FindingLifecycle = "enriched"
	FindingTriaged      FindingLifecycle = "triaged"
	FindingReady        FindingLifecycle = "ready"
	FindingReported     FindingLifecycle = "reported"
	FindingAcknowledged FindingLifecycle = "acknowledged"
	FindingFixed        FindingLifecycle = "fixed"
	FindingPublished    FindingLifecycle = "published"
	FindingRejected     FindingLifecycle = "rejected"
	FindingDuplicate    FindingLifecycle = "duplicate"
	// FindingNotSecurity is a real bug an analyst ruled out as a security
	// issue: it is kept for a public fix instead of a disclosure.
	FindingNotSecurity FindingLifecycle = "not_security"
)

type FindingNovelty string

const (
	FindingNoveltyUnfixed    FindingNovelty = "unfixed"
	FindingNoveltyFixed      FindingNovelty = "fixed"
	FindingNoveltyUnclear    FindingNovelty = "unclear"
	FindingNoveltyNotChecked FindingNovelty = "not_checked"
)

// FindingLifecycles lists every finding status in workflow order. Used to
// render the Status filter on the findings index.
var FindingLifecycles = []FindingLifecycle{
	FindingNew, FindingEnriched, FindingTriaged, FindingReady, FindingReported,
	FindingAcknowledged, FindingFixed, FindingPublished, FindingRejected, FindingDuplicate,
	FindingNotSecurity,
}

// ClosedFindingLifecycles are terminal or hidden-by-default findings.
var ClosedFindingLifecycles = []FindingLifecycle{
	FindingFixed, FindingPublished, FindingRejected, FindingDuplicate, FindingNotSecurity,
}

// Closed reports whether the lifecycle is terminal or hidden-by-default
// (fixed, published, rejected, duplicate, not_security) — a finding no
// longer in the active triage funnel. The in-memory counterpart to the
// "status NOT IN ClosedFindingLifecycles" filter used in queries.
func (s FindingLifecycle) Closed() bool {
	return slices.Contains(ClosedFindingLifecycles, s)
}

// SQLStringLiteral renders s as a single-quoted SQL string literal, doubling
// any embedded single quote. It is for splicing a TRUSTED CONSTANT into a
// query fragment that cannot take a bind parameter — e.g. a correlated
// subquery used inside an ORDER BY. It is defence-in-depth against a constant
// later gaining a quote, NOT a licence to interpolate user input: anything
// reachable from a request must still go through a `?` placeholder.
func SQLStringLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func ClosedFindingLifecycleSQLValues() string {
	values := make([]string, 0, len(ClosedFindingLifecycles))
	for _, status := range ClosedFindingLifecycles {
		values = append(values, SQLStringLiteral(string(status)))
	}
	return strings.Join(values, ", ")
}

// Advisory is a known security advisory from advisories.ecosyste.ms.
type Advisory struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`

	// SubprojectID links this advisory to the monorepo sub-package it affects,
	// matched during the attribution reconcile from the advisory's affected
	// package names. Nil means repo-level (unmatched, single-package repo, or
	// attribution disabled). Recomputed on each advisories/subprojects run.
	SubprojectID *uint `gorm:"index"`

	UUID           string
	URL            string
	Title          string
	Description    string
	Severity       string `gorm:"index"`
	CVSSScore      float64
	Classification string
	Packages       string     // comma-joined affected package names
	PublishedAt    *time.Time `gorm:"index"`
	WithdrawnAt    *time.Time

	CreatedAt time.Time
}

// AdvisoryAuditStatuses is the set of verdicts an advisory fix audit may
// record: the advertised fix held (fixed), can be circumvented (bypass),
// left the same bug class open elsewhere (variant), exceeds resource budget
// and the fix is unverified (incomplete), or the original
// reproduction fires again at the audited commit (regressed).
var AdvisoryAuditStatuses = map[string]bool{
	"fixed": true, "bypass": true, "variant": true, "regressed": true, "incomplete": true,
}

// AdvisoryAuditDecided is a where query filter: an 'incomplete' status should not override an earlier status
const AdvisoryAuditDecided = "advisory_audits.status <> 'incomplete'"

// AdvisoryAudit is one fix-audit verdict for a published advisory, written by
// the advisory-deep-dive skill. One row per advisory per run; the newest non-`incomplete` row
// per (repository, advisory) is authoritative. Keyed by advisory UUID rather
// than Advisory.ID because the advisories skill replaces Advisory rows
// wholesale on each run.
type AdvisoryAudit struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`
	ScanID       uint `gorm:"index"`

	AdvisoryUUID string `gorm:"index"`
	Status       string // one of AdvisoryAuditStatuses
	Evidence     string
	// FindingIDs is the comma-joined list of Finding row ids this audit
	// opened. Empty when Status is fixed.
	FindingIDs string
	// Commit is the audited commit, denormalized from the scan.
	Commit string

	CreatedAt time.Time
}

// InterchangeRecord is one federation record imported from a peer feed,
// stored verbatim so re-validating or re-applying it never depends on how
// the running version of scrutineer happened to interpret it. Unique per
// (feed, predicate_type, subject_digest): a peer refreshing a record
// replaces its own row, while two peers publishing conflicting verdicts
// for the same subject each keep theirs instead of one silently winning.
type InterchangeRecord struct {
	ID uint `gorm:"primarykey"`

	// Feed is the peer feed's git remote, part of the unique key.
	Feed          string `gorm:"uniqueIndex:idx_interchange_record,priority:1"`
	PredicateType string `gorm:"uniqueIndex:idx_interchange_record,priority:2"`
	// SubjectDigest is the record's subject sha256: the salted finding hash
	// for a claim, sha256 of the canonical repository URL for an opt-out or
	// route, sha256 of repository plus advisory id for a certificate.
	SubjectDigest string `gorm:"uniqueIndex:idx_interchange_record,priority:3"`
	// Record is the raw in-toto statement as published.
	Record string `gorm:"type:text"`
	// AppliedAt is when the import last acted on this record, or established
	// there was nothing local to act on. Null re-opens it on the next pass,
	// and a changed Record clears it, so a peer's correction is re-applied
	// and an opt-out published before its repository was imported here still
	// lands once the repository exists. An unchanged record keeps its stamp,
	// which is what stops the hourly pass from reinstating what an operator
	// deliberately cleared.
	AppliedAt *time.Time
	// AppliedRepositoryID is the repository row the stamp above was written
	// against, zero for the kinds that act on nothing local. Deleting that
	// repository re-opens the record, since the stamp only ever meant "this
	// row already carries it": without that, an opt-out applied before a
	// repository was deleted and re-added would leave the new row scannable
	// while the peer's request is still standing.
	AppliedRepositoryID uint `gorm:"index"`

	ReceivedAt time.Time
}

// Dependent is a package that depends on one of this repo's packages.
// Populated by the ecosystems dependents prefetch from packages.ecosyste.ms.
type Dependent struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`

	Name           string
	Ecosystem      string
	PURL           string
	RepositoryURL  string
	Downloads      int64 `gorm:"index"`
	DependentRepos int   `gorm:"index"`
	RegistryURL    string
	LatestVersion  string

	CreatedAt time.Time
}

// Dependency is one package dependency discovered by the git-pkgs job.
// Rows are replaced wholesale each time the job runs for a repository.
type Dependency struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`
	Name         string
	Ecosystem    string `gorm:"index"`
	PURL         string
	Requirement  string
	// RequirementUnresolved is true when Requirement still contains a
	// manifest-level expression such as ${project.version}. Advisory matching
	// should treat it as informational, not a concrete version/range.
	RequirementUnresolved bool
	RequirementResolution string
	DependencyType        string
	ManifestPath          string
	ManifestKind          string
	CreatedAt             time.Time
}

// ExpectedFinding is an operator-supplied benchmark target for a repository.
// It records a known vulnerable file/CWE pair that model-backed scans should
// rediscover. Matching intentionally ignores line numbers because they drift
// between versions.
type ExpectedFinding struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null;uniqueIndex:idx_expected_repo_file_cwe,priority:1"`
	Repository   Repository

	File string `gorm:"not null;uniqueIndex:idx_expected_repo_file_cwe,priority:2"`
	CWE  string `gorm:"not null;uniqueIndex:idx_expected_repo_file_cwe,priority:3"`
	CVE  string
	Note string `gorm:"type:text"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// FindingResolution says how a finding got resolved. Set by the analyst
// once disclosure runs its course.
type FindingResolution string

const (
	ResolutionFix        FindingResolution = "fix"
	ResolutionMigrate    FindingResolution = "migrate"
	ResolutionWorkaround FindingResolution = "workaround"
	ResolutionAdopt      FindingResolution = "adopt"
	ResolutionWontfix    FindingResolution = "wontfix"
)

// FindingSource is the provenance of a field value: produced by a
// deterministic tool, suggested by a model-backed skill, or set by the
// analyst. Analyst wins over model wins over tool.
type FindingSource string

const (
	SourceTool    FindingSource = "tool"
	SourceModel   FindingSource = "model_suggested"
	SourceAnalyst FindingSource = "analyst"
	SourceSystem  FindingSource = "system"
)

// Finding is one vulnerability reported by a scan. The Finding row holds
// the current value of every mutable field; FindingHistory records who
// changed each one and from which source. Labels, notes, communications,
// and references are normalised into sibling tables.
type Finding struct {
	ID     uint `gorm:"primarykey"`
	ScanID uint `gorm:"index;not null"`
	Scan   Scan
	// RepositoryID, Commit, and SubPath are denormalized from Scan so list
	// queries don't have to join through Scan (GORM's Preload/Joins on
	// Finding.Scan doesn't round-trip cleanly on sqlite). Set at
	// finding-create time and never changed. RepositoryID is not
	// marked not-null so AutoMigrate can widen the column on existing
	// databases without a default; BackfillFindingRepository fills
	// existing rows on startup.
	RepositoryID uint `gorm:"index;index:idx_findings_repo_fp,priority:1"`
	Commit       string
	SubPath      string `gorm:"index"`
	// Model is the model id of the scan that first produced this finding,
	// denormalized like Commit so exports and the reporting page can
	// attribute findings to a model without joining through Scan. Set at
	// finding-create time from the producing scan and never changed on
	// re-observation; BackfillFindingRepository fills rows that predate
	// the column. For findings imported from a scrutineer sharing bundle
	// it carries the *exporting* instance's producing model when the
	// bundle recorded one; the deterministic importers (SARIF, CSV,
	// markdown) run on a synchronous import scan that records no model,
	// so their findings stay empty, while the queued LLM ingest fallback
	// stamps its own resolved model like any skill run. ImportedFrom
	// disambiguates. Also empty when the producing scan predates
	// Scan.Model.
	Model string `gorm:"index"`

	// Fingerprint dedupes the same vulnerability reported by repeated
	// scans; see FingerprintFinding. ScanID/Commit are first-seen;
	// LastSeenScanID/LastSeenCommit/SeenCount track re-observation. The
	// composite index makes the (repo, fingerprint) lookup at ingest
	// cheap without requiring uniqueness (legacy rows may collide).
	Fingerprint    string `gorm:"index:idx_findings_repo_fp,priority:2"`
	LastSeenScanID uint
	LastSeenCommit string
	SeenCount      int
	// MissedCount/LastMissedScanID track the inverse: consecutive
	// same-skill full-repo rescans of this repo+subpath where the
	// fingerprint did NOT reappear. Reset to zero on the next
	// re-observation. Focus-area scans never increment it: they are only
	// in scope for their own slice, so a miss there says nothing. A
	// non-zero MissedCount is a hint the finding may have been fixed
	// upstream; it is not proof since model-driven audits are
	// nondeterministic.
	MissedCount      int
	LastMissedScanID uint

	// VID identifies the code being pointed at, not the finding: a hash
	// of the enclosing function (or file) bytes at each sink location,
	// computed by the vid CLI (github.com/andrew/VID) against the scanned
	// checkout. Two parties looking at the same code derive the same VID
	// without coordinating, so it correlates findings across tools and
	// reporters. Refreshed on re-observation so it tracks the code as it
	// drifts; empty when the vid binary was unavailable or no location
	// resolved to a file in the checkout. Unlike Fingerprint it is NOT
	// used for dedup: a VID changes whenever the function's bytes change.
	VID string `gorm:"column:vid;index"`

	FindingID string // e.g. F1, F2 within the report
	Sinks     string // comma-joined sink IDs
	Title     string
	Severity  string `gorm:"index"`
	// SeverityCaps is the newline-delimited set of deterministic cap reasons
	// applied by the latest authoritative verification. Unknown calibration
	// inputs never lower Severity; SeverityCalibrationIncomplete records that
	// an analyst still needs to resolve them.
	SeverityCaps                  string `gorm:"type:text"`
	SeverityCalibrationIncomplete bool
	Confidence                    string           `gorm:"index"` // high/medium/low; how certain the audit is
	Status                        FindingLifecycle `gorm:"index;default:new"`
	CWE                           string
	Location                      string
	// Locations is the newline-joined set of file:line positions for
	// findings that represent one rule firing many times (#191). The
	// first entry is duplicated in Location for the fingerprint and the
	// table-view link; this column carries the full set so the finding
	// page can list every hit. groupByFingerprint always seeds it with
	// the primary, so it is non-empty for any finding written through
	// the parser; rows that predate the column have it empty.
	Locations string `gorm:"type:text"`
	// Snippet is the source excerpt around Location (a few lines either
	// side), captured at ingest while the scanned checkout is still on
	// disk (#426). Empty for rows written before the column, for locations
	// that carry no line, or that did not resolve to a readable file in the
	// checkout; the markdown report skips the source block when empty.
	// Refreshed on re-observation like VID, but a stored snippet is never
	// wiped when a later scan cannot recompute it.
	Snippet  string `gorm:"type:text"`
	Affected string // version range
	// Reachability records whether a public entry point in the shipped
	// artefact reaches the sink with attacker-controlled input
	// (reachable), only a test driver does (harness_only), or the audit
	// could not decide (unclear). harness_only findings are real bugs
	// but not disclosable as vulnerabilities.
	Reachability string `gorm:"index"`
	// QualityTier classifies the sink: high (heap overflow, UAF, type
	// confusion, controllable write, shell/eval injection) versus low
	// (stack exhaustion, assertion failure, fixed-offset null deref, log
	// injection). Low-tier hits are signposts to keep looking nearby.
	QualityTier string `gorm:"index"`
	// Rule, Anchor and Instance are the reporting skill's identity for the
	// bug (#1335). Rule is a stable bug family as a lowercase slug. Anchor is
	// a short description of the broken root control that does not depend on
	// file layout. Instance tells apart sites one root cause exposes
	// independently. All three are optional and stored as reported.
	Rule     string `gorm:"index"`
	Anchor   string `gorm:"type:text"`
	Instance string
	// ImportedFrom names the external producer when the finding arrived
	// via /import (e.g. "CodeQL", "Snyk", "manual"). Empty for findings
	// scrutineer produced itself. Used as the skill-name input to the
	// fingerprint so re-importing the same external report dedupes.
	ImportedFrom string `gorm:"index"`

	// Disclosure / triage fields. Any of these may be set by a tool, a
	// model-backed skill, or the analyst; see FindingHistory for the trail.
	CVEID string
	// GHSAID is the GitHub Security Advisory identifier (GHSA-xxxx-xxxx-xxxx),
	// populated once the advisory has been published on GitHub. It sits
	// alongside CVEID; a finding may carry both.
	GHSAID string `gorm:"column:ghsa_id"`
	// CVSSVector is the canonical CVSS v3.x base vector (3.0 or 3.1).
	// CVSSv4Vector is the v4.0 base vector. Both may be populated when
	// the analyst (or the disclose skill) carries both forward, which
	// coordinators like the OSS-SIRT expect; v3.1 stays for legacy
	// pipelines that have not yet adopted v4. Each vector has its own
	// derived base-score column so the two scales do not get mixed up
	// (4.0 changes the metric set and the base-score formula).
	CVSSVector   string
	CVSSScore    float64
	CVSSv4Vector string  `gorm:"column:cvss_v4_vector"`
	CVSSv4Score  float64 `gorm:"column:cvss_v4_score"`
	FixVersion   string
	FixCommit    string
	// ReleasedAt, ReleaseTag, ReleaseURL record the upstream release
	// that first contained the fix. Written by the release-watch skill
	// once `status=fixed`, so the metrics in dora-metrics.md can compute
	// fixed-to-released latency rather than ending the funnel at the
	// commit landing. All three move together: zero/empty until a
	// release is found.
	ReleasedAt      *time.Time
	ReleaseTag      string
	ReleaseURL      string
	Resolution      FindingResolution `gorm:"index"`
	DisclosureDraft string            `gorm:"type:text"`
	// DisclosureTitle is the disclose skill's drafted GHSA summary
	// (report.json's ghsa.summary), which may differ from Finding.Title:
	// the finding's own title is set at audit time and preserved across
	// disclose re-runs, while this is the disclosure-specific headline
	// meant for the GHSA/VINCE form. Analyst-editable like the rest of
	// this block.
	DisclosureTitle string `gorm:"type:text"`
	// SuggestedRecipients routes the disclosure to the file-level owners
	// of Location (CODEOWNERS entries or, absent those, recent non-bot
	// committers) because the repo-level maintainers list is too coarse
	// on large projects. Comma-joined free text with provenance, usually
	// produced by the disclose skill but also editable via the finding
	// form and the PATCH API.
	SuggestedRecipients string `gorm:"type:text"`
	// FederationClaimContacts holds the peer contacts returned by the
	// outbound claim-check that ran when this finding was about to be
	// reported, comma-joined. Non-empty means at least one federation peer
	// already holds the same finding and the attempt was refused so the
	// analyst coordinates first; a recorded claim is also the
	// acknowledgement, so the next attempt goes through. Any status change
	// clears it, reported or not, so it cannot stand in for a fresh check
	// after a reopen.
	FederationClaimContacts string `gorm:"type:text"`
	FederationClaimAt       *time.Time
	Assignee                string `gorm:"index"`
	// DuplicateOfID is the canonical finding that finding-dedup merged this
	// one into. It is only meaningful while Status is duplicate.
	DuplicateOfID uint `gorm:"index"`
	// LastRevalidateVerdict caches the latest verdict from the
	// revalidate skill (true_positive | false_positive | already_fixed
	// | uncertain; empty when revalidate has not run) so the audit
	// queue can filter on an indexed column rather than LIKE-scanning
	// finding_notes for the revalidate header.
	LastRevalidateVerdict string `gorm:"index"`
	// ProductionViability caches the newest immutable critic assessment so
	// finding lists and disclosure gates do not need to parse report JSON or
	// join the attack-path history. The append-only FindingAttackPath row is
	// the source of truth; this column is only its current projection.
	ProductionViability string `gorm:"index"`
	// Novelty records whether the finding's source location changed between
	// the scanned commit and the HEAD inspected by revalidate. A touched file
	// starts as unclear until revalidate classifies the staged diff.
	Novelty              FindingNovelty `gorm:"index"`
	NoveltyCheckedCommit string
	NoveltyCheckedAt     *time.Time
	// SuggestedFix is a unified diff from the patch skill that has passed
	// the applicability gate (parses, targets real files, touches a file
	// named in Location, git apply --check clean). Empty when no patch has
	// run or the gate rejected it. SuggestedFixCommit is the sha it applies to.
	SuggestedFix       string `gorm:"type:text"`
	SuggestedFixCommit string

	// BreakingChange and BreakingChangeRationale are the verdict of the
	// breaking-change skill, which analyses the SuggestedFix diff for
	// public-API changes that would break top dependents. Empty when
	// the skill has not run; one of `breaking`, `non_breaking`, or
	// `unknown` once it has. Rationale is the prose the analyst reads,
	// including a bullet list of affected dependents when the verdict
	// is `breaking`.
	BreakingChange          string `gorm:"index"`
	BreakingChangeRationale string `gorm:"type:text"`

	// ExploitedInWild is the analyst's call on whether this finding is
	// known to be exploited at the time of disclosure. One of `yes`,
	// `no`, or empty (`unknown`). Disclosure coordinators ask for this
	// (the OSS-SIRT intake list includes it) and a `yes` changes triage
	// priority. Automation never sets this column: a model guess at
	// exploitation is worse than no answer. Updates flow through
	// WriteFindingField with source=analyst so the timestamp lives in
	// FindingHistory.
	ExploitedInWild string `gorm:"index"`
	// ExploitedInWildEvidence is the source note for the value above:
	// who reported it, the ticket or article link, what the analyst saw.
	// Free-text; empty when the analyst has not weighed in.
	ExploitedInWildEvidence string `gorm:"type:text"`

	// Mitigation is the body of operational mitigation guidance the
	// `mitigate` skill drafts: workarounds consumers can apply now
	// (config flags, input restrictions, safe defaults), plus detection
	// guidance for what to log and what to alert on while the fix is in
	// flight. Markdown. MitigationSemgrep is the optional semgrep rule
	// the same skill emits when the vulnerable pattern is structural
	// enough to flag reliably; YAML, empty when no rule was warranted.
	Mitigation        string `gorm:"type:text"`
	MitigationSemgrep string `gorm:"type:text"`

	// MinimizedReproducer is the minimize skill's confirmed smaller reproduction, kept beside Validation.
	MinimizedReproducer string `gorm:"type:text"`

	// Per-step prose from the six-step audit checklist.
	Trace      string `gorm:"type:text"`
	Boundary   string `gorm:"type:text"`
	Validation string `gorm:"type:text"`
	PriorArt   string `gorm:"type:text"`
	Reach      string `gorm:"type:text"`
	Rating     string `gorm:"type:text"`

	// DupCheck is the audit agent's one-sentence rationale for why this
	// finding is distinct from the sibling findings already filed under the
	// same ScanGroup: which ones it compared against and why this is not a
	// duplicate. The dedup judge weighs it alongside fingerprint matching.
	// Empty for findings from skills that do not emit it.
	DupCheck string `gorm:"type:text"`

	Labels                 []FindingLabel          `gorm:"many2many:finding_labels_join"`
	Notes                  []FindingNote           `gorm:"constraint:OnDelete:CASCADE"`
	Communications         []FindingCommunication  `gorm:"constraint:OnDelete:CASCADE"`
	References             []FindingReference      `gorm:"constraint:OnDelete:CASCADE"`
	DisclosureSubmissions  []DisclosureSubmission  `gorm:"constraint:OnDelete:CASCADE" json:"-"`
	History                []FindingHistory        `gorm:"constraint:OnDelete:CASCADE"`
	Verifications          []FindingVerification   `gorm:"constraint:OnDelete:CASCADE"`
	PoC                    *FindingPoC             `gorm:"constraint:OnDelete:CASCADE"`
	AttackPaths            []FindingAttackPath     `gorm:"constraint:OnDelete:CASCADE"`
	RemediationAttempts    []RemediationAttempt    `gorm:"constraint:OnDelete:CASCADE"`
	RemediationValidations []RemediationValidation `gorm:"constraint:OnDelete:CASCADE"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// Summary gives a one-paragraph digest of the finding: first paragraph of
// Trace when present, else the Title. Kept as a method so templates can
// treat it like any other field without callers recomputing it.
func (f Finding) Summary() string {
	if f.Trace == "" {
		return f.Title
	}
	if i := strings.Index(f.Trace, "\n\n"); i > 0 {
		return f.Trace[:i]
	}
	return f.Trace
}

// LocationList splits the Locations column into its file:line entries.
// Returns nil for single-location findings (Locations empty), so
// templates can range without an explicit emptiness check.
func (f Finding) LocationList() []string {
	if f.Locations == "" {
		return nil
	}
	out := strings.Split(f.Locations, "\n")
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
	}
	return out
}

// SeverityCapList splits the current deterministic severity-cap projection
// into display/API entries.
func (f Finding) SeverityCapList() []string {
	caps := make([]string, 0)
	for line := range strings.SplitSeq(f.SeverityCaps, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			caps = append(caps, line)
		}
	}
	return caps
}

// ExtraLocationCount is the number of grouped match positions beyond the
// primary one shown in Location. Used by table views to render a "+N"
// badge without unpacking the full list.
func (f Finding) ExtraLocationCount() int {
	n := len(f.LocationList())
	if n <= 1 {
		return 0
	}
	return n - 1
}

// FindingLabel is a tag independent of the lifecycle status. A finding can
// carry multiple labels (wontfix, needs-info, regression, etc.).
type FindingLabel struct {
	ID    uint   `gorm:"primarykey"`
	Name  string `gorm:"uniqueIndex;not null"`
	Color string // CSS hex color for the badge

	CreatedAt time.Time
}

// FindingNote is one timestamped internal analyst note about a finding.
// Replaces the old single Notes column so the comment trail is preserved.
type FindingNote struct {
	ID        uint   `gorm:"primarykey"`
	FindingID uint   `gorm:"index;not null"`
	Body      string `gorm:"type:text"`
	By        string // free-text author; scrutineer is single-user so usually empty

	CreatedAt time.Time
}

// FindingCommunication is one external interaction about a finding: an
// email to the maintainer, an inbound reply, a GHSA submission, etc.
// Kept distinct from FindingNote since the semantics (channel, direction,
// external actor) don't fit a generic note.
type FindingCommunication struct {
	ID        uint   `gorm:"primarykey"`
	FindingID uint   `gorm:"index;not null"`
	Channel   string // email | ghsa | issue | pr | direct | registry
	Direction string // outbound | inbound
	Actor     string // name/handle of the other party
	Body      string `gorm:"type:text"`
	// OfferedHelp (optional): pr | funding | adoption | none.
	// Lets disclosure tracking distinguish "reported a bug" from
	// "reported a bug and offered a PR/funding".
	OfferedHelp string
	At          time.Time

	CreatedAt time.Time
}

// FindingReference is an external URL related to a finding: the upstream
// issue/PR, a CVE or GHSA record, a fix commit, a blog post.
//
// (FindingID, URL) is unique: one URL is one reference on one finding, and a
// repeat write enriches that row rather than adding a second. AddFindingReference
// keeps sequential writers idempotent, but its lookup-then-insert cannot make
// two concurrent writers atomic on its own, so the index is the backstop. Rows
// written before it existed are merged by mergeDuplicateFindingReferences.
type FindingReference struct {
	ID        uint   `gorm:"primarykey"`
	FindingID uint   `gorm:"index;not null;uniqueIndex:idx_finding_ref_url,priority:1"`
	URL       string `gorm:"uniqueIndex:idx_finding_ref_url,priority:2"`
	// Tags is comma-joined: issue, pr, cve, ghsa, patch, advisory, discussion, article.
	Tags    string
	Summary string

	CreatedAt time.Time
}

// CSAF 2.0 product_status buckets, reused as the FindingDependent.Status
// enum so the VEX export can pass them through without translation.
const (
	ExposureKnownAffected      = "known_affected"
	ExposureKnownNotAffected   = "known_not_affected"
	ExposureUnderInvestigation = "under_investigation"
	ExposureFixed              = "fixed"
)

// DependentCampaignStatus is the operator-managed outreach state for one
// finding/dependent pair. It is deliberately separate from exposure status:
// whether a consumer is affected and whether it has answered a migration
// campaign are independent facts.
type DependentCampaignStatus string

const (
	CampaignNotified DependentCampaignStatus = "notified"
	CampaignAcked    DependentCampaignStatus = "acked"
	CampaignMigrated DependentCampaignStatus = "migrated"
	CampaignDeclined DependentCampaignStatus = "declined"
	CampaignSilent   DependentCampaignStatus = "silent"
)

// DependentCampaignStatuses lists campaign states in workflow order.
var DependentCampaignStatuses = []DependentCampaignStatus{
	CampaignNotified, CampaignAcked, CampaignMigrated, CampaignDeclined, CampaignSilent,
}

// ValidDependentCampaignStatus reports whether status is a campaign state
// the database accepts. Empty clears campaign tracking for the pair.
func ValidDependentCampaignStatus(status DependentCampaignStatus) bool {
	switch status {
	case "", CampaignNotified, CampaignAcked, CampaignMigrated, CampaignDeclined, CampaignSilent:
		return true
	}
	return false
}

// CSAF 2.0 VEX flag labels. Only valid when Status is known_not_affected.
const (
	JustifComponentNotPresent        = "component_not_present"
	JustifVulnerableCodeNotPresent   = "vulnerable_code_not_present"
	JustifVulnerableCodeNotInPath    = "vulnerable_code_not_in_execute_path"
	JustifVulnerableCodeNotReachable = "vulnerable_code_cannot_be_controlled_by_adversary"
	JustifInlineMitigationsExist     = "inline_mitigations_already_exist"
)

// ValidExposureStatus reports whether s is one of the CSAF product_status
// buckets FindingDependent stores. Empty is treated as under_investigation
// by the caller; this returns false on empty.
func ValidExposureStatus(s string) bool {
	switch s {
	case ExposureKnownAffected, ExposureKnownNotAffected, ExposureUnderInvestigation, ExposureFixed:
		return true
	}
	return false
}

// ValidExposureJustification reports whether j is one of the CSAF VEX
// flag labels. Empty is valid (no flag attached).
func ValidExposureJustification(j string) bool {
	if j == "" {
		return true
	}
	switch j {
	case JustifComponentNotPresent, JustifVulnerableCodeNotPresent,
		JustifVulnerableCodeNotInPath, JustifVulnerableCodeNotReachable,
		JustifInlineMitigationsExist:
		return true
	}
	return false
}

// FindingDependent records, per (finding, dependent), whether that
// downstream consumer of the vulnerable library reaches the sink. Status
// mirrors the CSAF 2.0 product_status bucket so the VEX export can stream
// it through unchanged; Justification holds a CSAF VEX flag label and is
// only set when Status is known_not_affected. ScanCommit is the dependent
// repo HEAD when the call was made so a later rescan can tell whether
// the answer is still valid.
type FindingDependent struct {
	ID          uint `gorm:"primarykey"`
	FindingID   uint `gorm:"index;not null;uniqueIndex:idx_finding_dependent"`
	DependentID uint `gorm:"index;not null;uniqueIndex:idx_finding_dependent"`

	Status        string `gorm:"index"` // known_affected | known_not_affected | under_investigation | fixed
	Justification string // CSAF VEX flag label, only for known_not_affected
	Rationale     string `gorm:"type:text"`

	ScanID     *uint
	ScanCommit string

	CampaignStatus    DependentCampaignStatus `gorm:"index"`
	CampaignNote      string                  `gorm:"type:text"`
	CampaignUpdatedAt *time.Time

	CreatedAt time.Time
	UpdatedAt time.Time
}

// FindingHistory records every change to a mutable field on a Finding.
// Together with the Finding row's current columns it gives you "what is
// the current value, who set it, from what source, and when".
type FindingHistory struct {
	ID        uint          `gorm:"primarykey"`
	FindingID uint          `gorm:"index;not null"`
	Field     string        `gorm:"index"` // e.g. severity, cvss_vector, status
	OldValue  string        `gorm:"type:text"`
	NewValue  string        `gorm:"type:text"`
	Source    FindingSource `gorm:"index"`
	By        string        // free text, or the skill name for model_suggested writes

	CreatedAt time.Time
}

// AuditEvent records an append-only event for any auditable entity. It sits
// alongside FindingHistory, which remains the specialised field-level record
// for findings. Payload is JSON stored as text so the schema stays portable
// between SQLite and PostgreSQL.
type AuditEvent struct {
	ID uint `gorm:"primarykey"`
	// Kind identifies the action, for example scan.started or scan.failed.
	Kind string `gorm:"not null;index:idx_audit_events_kind_created_at,priority:1"`
	// SubjectType and SubjectID form a polymorphic reference to the entity the
	// event describes, for example scan/42 or finding/17.
	SubjectType string `gorm:"not null;index:idx_audit_events_subject,priority:1"`
	SubjectID   uint   `gorm:"not null;index:idx_audit_events_subject,priority:2"`
	Actor       string
	Source      FindingSource `gorm:"not null;index"`
	Payload     string        `gorm:"type:text;not null"`
	CreatedAt   time.Time     `gorm:"index:idx_audit_events_kind_created_at,priority:2"`
}

// ScanPreflightReceipt pins a live probe to the immutable claim-time recipe.
// Rows are append-only for the lifetime of the scan.
type ScanPreflightReceipt struct {
	ID           uint   `gorm:"primarykey"`
	ScanID       uint   `gorm:"not null;uniqueIndex:idx_scan_preflight_probe"`
	ProbeID      string `gorm:"not null;uniqueIndex:idx_scan_preflight_probe"`
	RecipeSHA256 string
	Report       string `gorm:"type:text;not null"`
	CreatedAt    time.Time
}

// FindingReview is a structured human verdict against an automation
// outcome. Verdict mirrors the revalidate skill's enum so reviewer
// agreement with the model can be measured directly. AutomatedOutcome
// snapshots what the automation said about this finding at the moment
// of review (typically the last revalidate verdict; empty when no
// automation has spoken yet or the decision does not assess automation).
// This is the data behind the audit queue
// in internal/web/audit.go: surfacing recently auto-bucketed findings
// without lasting marks of human review, so the TOC can confirm the
// automation is calibrated and so the agreement rate is computable.
type FindingReview struct {
	ID        uint   `gorm:"primarykey" json:"id"`
	FindingID uint   `gorm:"index;not null" json:"finding_id"`
	Verdict   string `gorm:"index" json:"verdict"` // true_positive | false_positive | already_fixed | uncertain
	Reason    string `gorm:"type:text" json:"reason"`
	// AutomatedOutcome is the automation verdict (revalidate's) the
	// human is judging. Empty when revalidate has not run on this
	// finding or the decision does not assess automation (rejection dialog);
	// agreement metrics ignore reviews with empty automated
	// outcomes since there is nothing to compare to.
	AutomatedOutcome string `gorm:"index" json:"automated_outcome"`
	Reviewer         string `json:"reviewer"`
	// Snapshot the observation being reviewed; later rescans may move the case.
	SourceScanID       uint   `json:"source_scan_id"`
	SourceCommit       string `json:"source_commit"`
	FindingFingerprint string `json:"finding_fingerprint"`
	FindingPath        string `gorm:"index" json:"finding_path"`
	CWE                string `json:"cwe"`

	CreatedAt time.Time `json:"created_at"`
}

// FindingVerification is one immutable grading record produced by a
// finding-scoped verify scan. Report preserves the complete structured rubric;
// Status and Score are promoted for cheap display and filtering. Score is nil
// for legacy reports and rubric reports that remain internally inconsistent
// after the repair attempt.
type FindingVerification struct {
	ID        uint   `gorm:"primarykey"`
	FindingID uint   `gorm:"index;not null;uniqueIndex:idx_finding_verification_scan,priority:1"`
	ScanID    uint   `gorm:"not null;uniqueIndex:idx_finding_verification_scan,priority:2"`
	Status    string `gorm:"index;not null"`
	Score     *float64
	Report    string `gorm:"type:text;not null"`

	CreatedAt time.Time
}

const (
	ProductionViabilityViable            = "VIABLE"
	ProductionViabilityNonViable         = "NON_VIABLE"
	ProductionViabilitySampleOrTest      = "SAMPLE_OR_TEST"
	ProductionViabilityConditionalViable = "CONDITIONAL_VIABLE"
)

// FindingAttackPath is one immutable release-viability assessment produced
// by a finding-scoped critic scan. Report preserves the complete structured
// attack-path record; ProductionViability is promoted for display and
// filtering. The same scan cannot be recorded twice when parser work retries.
type FindingAttackPath struct {
	ID                  uint   `gorm:"primarykey"`
	FindingID           uint   `gorm:"index;not null;uniqueIndex:idx_finding_attack_path_scan,priority:1"`
	ScanID              uint   `gorm:"not null;uniqueIndex:idx_finding_attack_path_scan,priority:2"`
	ProductionViability string `gorm:"index;not null"`
	Report              string `gorm:"type:text;not null"`

	CreatedAt time.Time
}

// RemediationAttempt is one immutable patch that passed the host-side
// applicability gate. Attempt numbers are scoped to a finding; PatchScanID
// makes parser retries idempotent. Finding.SuggestedFix remains the convenient
// projection of the newest attempt, not the source of remediation history.
type RemediationAttempt struct {
	ID          uint   `gorm:"primarykey"`
	FindingID   uint   `gorm:"not null;uniqueIndex:idx_remediation_attempt_number,priority:1"`
	PatchScanID uint   `gorm:"not null;uniqueIndex"`
	Attempt     int    `gorm:"not null;uniqueIndex:idx_remediation_attempt_number,priority:2"`
	Patch       string `gorm:"type:text;not null"`
	BaseCommit  string `gorm:"not null"`

	CreatedAt time.Time
}

const (
	ReattackFailedToBypass = "failed_to_bypass"
	ReattackBypassedPatch  = "bypassed_patch"
	ReattackInconclusive   = "inconclusive"
)

// RemediationValidation is one immutable re-attack result for a patch
// attempt. Report carries every generated variant and the benign control;
// promoted fields support fail-closed display and filtering without parsing
// arbitrary JSON in hot paths.
type RemediationValidation struct {
	ID                   uint   `gorm:"primarykey"`
	FindingID            uint   `gorm:"index;not null"`
	RemediationAttemptID uint   `gorm:"index;not null;uniqueIndex:idx_remediation_validation_scan,priority:1"`
	ScanID               uint   `gorm:"not null;uniqueIndex:idx_remediation_validation_scan,priority:2"`
	RootCauseStatus      string `gorm:"index;not null"`
	ValidVariants        int
	BenignControlPassed  bool
	BypassInput          string `gorm:"type:text"`
	Report               string `gorm:"type:text;not null"`

	CreatedAt time.Time
}

// Skill is one scan recipe expressed as a claude-code skill. It maps 1:1 to
// the agentskills.io SKILL.md format: Body is the markdown that sits after
// the frontmatter, the other fields are frontmatter. Metadata holds the raw
// YAML map serialised as JSON so we do not lose scrutineer-specific keys
// (scrutineer.output_file, scrutineer.output_schema, scrutineer.output_kind,
// scrutineer.max_turns, scrutineer.model).
//
// Skills loaded from a local directory or git repo have Source set; skills
// created in the UI have Source="ui". Version bumps on every save so old
// scans can point at the exact version they used.
type Skill struct {
	ID uint `gorm:"primarykey"`

	Name          string `gorm:"uniqueIndex;not null"`
	Description   string
	License       string
	Compatibility string
	AllowedTools  string
	Metadata      string `gorm:"type:text"` // raw frontmatter metadata map as JSON

	Body       string `gorm:"type:text"` // markdown body after frontmatter
	SchemaJSON string `gorm:"type:text"` // optional schema.json contents
	OutputFile string // from metadata["scrutineer.output_file"]
	OutputKind string `gorm:"index"` // from metadata["scrutineer.output_kind"]
	MaxTurns   int    // from metadata["scrutineer.max_turns"]
	Model      string // from metadata["scrutineer.model"]; empty = use scan/server default
	// Thresholds: MinConfidence drops findings below the given confidence
	// before they are written; FailOn marks the scan failed if any
	// finding's severity is at or above it; ReportOn is the default
	// severity floor for the repo findings tab. All optional.
	MinConfidence string
	ReportOn      string
	FailOn        string

	Version int  `gorm:"not null;default:1"`
	Active  bool `gorm:"not null;default:true"`

	// RequiresRemote opts a skill out of running on local-directory
	// repositories (file:// URLs). Set via the SKILL.md frontmatter key
	// `scrutineer.requires_remote: true` on skills that need a forge URL
	// or remote-only data (fork, exposure, ecosyste.ms enrichment).
	// Default false so newly added skills work on local scans unless they
	// declare otherwise.
	RequiresRemote bool
	// RecurseSubmodules initializes shallow Git submodules before the skill runs.
	RecurseSubmodules bool
	// FullHistory clones the repository's full Git history before the skill runs.
	FullHistory bool

	// RequiresProfile constrains the skill to a single registered runner
	// profile (e.g. "php"). Set via `scrutineer.requires_profile` in the
	// SKILL.md frontmatter. Empty means no constraint; any other value
	// must match a profile registered in worker.builtinProfiles. Enqueue
	// rejects mismatched overrides with 400; the worker fails the scan if
	// auto-detection resolves to a different profile.
	RequiresProfile string

	// Paths and IgnorePaths are newline-joined shell-glob patterns from
	// scrutineer.paths / scrutineer.ignore_paths in the frontmatter. When
	// Paths is non-empty the skill sees only files matching one of its
	// patterns and the builtin skip list is bypassed; IgnorePaths is
	// always applied on top. See internal/skills.PathIncluded.
	Paths       string `gorm:"type:text"`
	IgnorePaths string `gorm:"type:text"`

	// Requires is a newline-joined list of skill names that must have a
	// completed scan on the same repository before this skill can run.
	// Set via `scrutineer.requires` in the SKILL.md frontmatter. The
	// worker re-queues a job whose prereqs are not yet satisfied; see
	// worker.preflightSkill. A prereq that is unregistered, disabled, or
	// never enqueued for the repo is treated as satisfied so gating
	// decisions in triage do not deadlock dependent skills.
	Requires string `gorm:"type:text"`
	// Runtime capabilities checked before spending any model turns.
	RequiresCommands string `gorm:"type:text"`
	RequiresFeatures string `gorm:"type:text"`
	DegradedMode     bool
	// PoCField is set via `scrutineer.poc_field`.
	PoCField string `gorm:"column:poc_field"`

	Source     string // "bundled" | "local" | "remote" | "ui"
	SourcePath string // directory on disk (bundled/local/remote) or empty (ui)
	SourceHash string // sha256 of SKILL.md + schema.json contents

	CreatedAt time.Time
	UpdatedAt time.Time
}

// RetireDependentsSkill deactivates the removed bundled dependents skill on
// upgraded instances. LoadDirectory upserts active skills but does not prune
// directories that disappeared from the bundled set, so the old local row would
// otherwise stay clickable in the UI.
func RetireDependentsSkill(gdb *gorm.DB) error {
	return gdb.Model(&Skill{}).
		Where("name = ? AND source = ?", "dependents", "local").
		Update("active", false).Error
}

// CostUnpriced reports whether the scan recorded token usage but no cost: the
// backend reported none and no price table knows the model, so the zero is
// a missing price rather than a free run or a run that never reached the model.
func (s Scan) CostUnpriced() bool {
	return s.CostUSD == 0 && s.InputTokens+s.OutputTokens+s.CacheReadTokens+s.CacheWriteTokens > 0
}

func (s Scan) Duration() time.Duration {
	if s.StartedAt == nil || s.FinishedAt == nil {
		return 0
	}
	return s.FinishedAt.Sub(*s.StartedAt)
}

// TotalInputTokens is everything billed on the input side: fresh input plus
// both cache categories.
func (s Scan) TotalInputTokens() int {
	return s.InputTokens + s.CacheReadTokens + s.CacheWriteTokens
}

// CacheHitRatio is the share of total input tokens served from the prompt
// cache. 0 when nothing has been recorded.
func (s Scan) CacheHitRatio() float64 {
	total := s.TotalInputTokens()
	if total == 0 {
		return 0
	}
	return float64(s.CacheReadTokens) / float64(total)
}

// HasExportableReport reports whether a scan's own result has substantive
// content for generic Markdown export. Disclosure availability is checked
// separately against the saved finding draft.
func (s Scan) HasExportableReport() bool {
	// Non-object reports use a size floor; JSON objects are checked structurally.
	const nonObjectReportMinLen = 20
	if s.FindingsCount > 0 {
		return true
	}
	raw := strings.TrimSpace(s.Report)
	if raw == "" {
		return false
	}
	var top map[string]any
	if err := json.Unmarshal([]byte(raw), &top); err == nil {
		for _, v := range top {
			if !isEmptyJSONValue(v) {
				return true
			}
		}
		return false
	}
	return len(raw) > nonObjectReportMinLen
}

// isEmptyJSONValue returns true for the JSON values that carry no
// information — "", [], {}, null. Numbers and booleans are always
// counted as content, on the theory that a skill bothering to emit
// "version": 1 had a reason to.
func isEmptyJSONValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	default:
		return false
	}
}

func (s ScanStatus) Terminal() bool {
	return s == ScanDone || s == ScanFailed || s == ScanCancelled || s == ScanSkipped
}

const (
	scanPriorityRunning = iota
	scanPriorityQueued
	scanPriorityPaused
	scanPriorityTerminal
)

func StatusPriorityFor(s ScanStatus) int {
	switch s {
	case ScanRunning:
		return scanPriorityRunning
	case ScanQueued:
		return scanPriorityQueued
	case ScanPaused:
		return scanPriorityPaused
	default:
		return scanPriorityTerminal
	}
}

// connectionPragmas are appended to the DSN so the modernc driver applies
// them on every connection it opens, not just whichever pooled connection a
// post-open gdb.Exec happens to land on (#457). foreign_keys and
// busy_timeout are per-connection in SQLite; setting them once via Exec
// left most of the pool running with the defaults (foreign_keys=OFF,
// busy_timeout=0), which #453 observed as 3/8 connections without FK
// enforcement. journal_mode is per-database and persistent, so it would
// stick after one Exec, but setting it here keeps all three together.
const (
	busyTimeoutPragma = "_pragma=busy_timeout(5000)"
	connectionPragmas = "_pragma=foreign_keys(1)&" + busyTimeoutPragma + "&_pragma=journal_mode(WAL)"
)

// databaseSchemaVersion stops guarded older binaries before AutoMigrate can
// change a schema written by a newer build. Bump it with incompatible schema
// changes.
const databaseSchemaVersion = 1

// withPragmas appends connectionPragmas to dsn, joining with ? or &
// depending on whether dsn already carries a query string (the in-memory
// test DSNs do). A busy_timeout already in dsn is kept.
func withPragmas(dsn string) string {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	pragmas := connectionPragmas
	if strings.Contains(dsn, "_pragma=busy_timeout(") {
		pragmas = strings.Replace(pragmas, busyTimeoutPragma+"&", "", 1)
	}
	return dsn + sep + pragmas
}

// Connect opens dsn with the standard pragmas and logger but performs no
// migration. Open is Connect plus the full migration path.
func Connect(dsn string) (*gorm.DB, error) {
	return connectBackend(Options{Dialect: DialectSQLite, DSN: dsn})
}

func connectBackend(opts Options) (*gorm.DB, error) {
	cfg := &gorm.Config{
		Logger: logger.Default.LogMode(logger.Warn),
	}
	var (
		dialector gorm.Dialector
		openErr   string
	)
	switch opts.Dialect {
	case DialectPostgres:
		dialector, openErr = postgres.Open(opts.DSN), "open postgres"
	case DialectSQLite, "":
		dialector, openErr = sqlite.Open(withPragmas(opts.DSN)), "open sqlite"
	default:
		return nil, fmt.Errorf("unknown database dialect %q", opts.Dialect)
	}
	gdb, err := gorm.Open(dialector, cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", openErr, err)
	}
	if opts.Dialect == DialectPostgres {
		if err := registerTextSanitizer(gdb); err != nil {
			return nil, fmt.Errorf("register text sanitizer: %w", err)
		}
	}
	return gdb, nil
}

func Open(dsn string) (*gorm.DB, error) {
	return OpenBackend(Options{Dialect: DialectSQLite, DSN: dsn})
}

// OpenBackend connects to the selected backend and applies its schema migrations.
func OpenBackend(opts Options) (*gorm.DB, error) {
	gdb, err := connectBackend(opts)
	if err != nil {
		return nil, err
	}
	if opts.Dialect == DialectPostgres {
		err = gdb.Transaction(func(tx *gorm.DB) error {
			// Hold the lock through every schema check and DDL statement.
			if err := tx.Exec("SELECT pg_advisory_xact_lock(?)", postgresMigrationLock).Error; err != nil {
				return err
			}
			return migrate(tx)
		})
	} else {
		err = migrate(gdb)
	}
	if err != nil {
		if sqldb, dbErr := gdb.DB(); dbErr == nil {
			_ = sqldb.Close()
		}
		return nil, err
	}
	return gdb, nil
}

const postgresMigrationLock int64 = 0x736372757469
const postgresSchemaVersionKey = "database_schema_version"

// MigrationSettingKeys lists the settings rows migrate writes, which a database copy skips.
func MigrationSettingKeys() []string {
	return []string{postgresSchemaVersionKey, repositoryOriginBackfillKey}
}

// Models lists every GORM model the schema migrates.
func Models() []any {
	return []any{
		&Repository{}, &Scan{},
		&Finding{}, &FindingLabel{}, &FindingNote{}, &DisclosureSubmission{},
		&FindingCommunication{}, &FindingReference{}, &FindingHistory{}, &FindingReview{}, &FeedbackConfirmation{}, &FindingVerification{}, &FindingAttackPath{}, &FindingObservation{}, &ScanPreflightReceipt{}, &ScanGroupBudget{},
		&RemediationAttempt{}, &RemediationValidation{}, &AuditEvent{}, &FindingPoC{}, &ImportArtifact{},
		&Dependency{}, &ExpectedFinding{}, &Package{}, &PackageAlternative{}, &Dependent{}, &FindingDependent{}, &Advisory{}, &AdvisoryAudit{},
		&Maintainer{}, &MaintainerActivity{}, &Skill{}, &Subproject{}, &ComplianceControl{},
		&SBOMUpload{}, &SBOMPackage{}, &CNA{}, &Setting{},
		&Conversation{}, &ChatMessage{}, &InterchangeRecord{}, &CandidateAssessment{}, &CandidateDecision{},
	}
}

func migrate(gdb *gorm.DB) error {
	foundSchemaVersion, err := checkDatabaseSchemaVersion(gdb)
	if err != nil {
		return err
	}
	if err := preMigrate(gdb); err != nil {
		return fmt.Errorf("premigrate: %w", err)
	}
	if gdb.Name() == string(DialectPostgres) && !gdb.Migrator().HasTable(&Scan{}) {
		// Create both sides of the scans/findings cycle before adding foreign keys.
		gdb.DisableForeignKeyConstraintWhenMigrating = true
		err := gdb.AutoMigrate(Models()...)
		gdb.DisableForeignKeyConstraintWhenMigrating = false
		if err != nil {
			return fmt.Errorf("automigrate tables: %w", err)
		}
	}
	if err := gdb.AutoMigrate(Models()...); err != nil {
		return fmt.Errorf("automigrate: %w", err)
	}
	if err := ensureRepositoryOriginBackfill(gdb); err != nil {
		return fmt.Errorf("repository origin backfill: %w", err)
	}
	if err := gdb.Exec(`CREATE INDEX IF NOT EXISTS idx_scans_priority_id ON scans (status_priority, id DESC)`).Error; err != nil {
		return err
	}
	// Subproject identity is (repository_id, path): the upsert in
	// parseSubprojectsOutput keys on it so ids stay stable across skill
	// re-runs (Package/Advisory.SubprojectID reference them). Collapse any
	// duplicate rows left by the pre-upsert wholesale-replace path — keeping
	// the lowest id — before adding the unique index so its creation can't
	// fail on historic data. Gated on the index's absence so this is a true
	// one-shot migration: once the index exists there can be no duplicates,
	// and re-running the full-table dedup scan on every boot would be wasted
	// work.
	if !gdb.Migrator().HasIndex(&Subproject{}, "idx_subprojects_repo_path") {
		if err := gdb.Exec(`DELETE FROM subprojects WHERE id NOT IN (SELECT MIN(id) FROM subprojects GROUP BY repository_id, path)`).Error; err != nil {
			return err
		}
		if err := gdb.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_subprojects_repo_path ON subprojects (repository_id, path)`).Error; err != nil {
			return err
		}
	}
	if foundSchemaVersion < databaseSchemaVersion {
		if gdb.Name() == string(DialectPostgres) {
			return SetSetting(gdb, postgresSchemaVersionKey, strconv.Itoa(databaseSchemaVersion))
		}
		if err := gdb.Exec(fmt.Sprintf("PRAGMA user_version = %d", databaseSchemaVersion)).Error; err != nil {
			return fmt.Errorf("record database schema version: %w", err)
		}
	}
	return nil
}

func checkDatabaseSchemaVersion(gdb *gorm.DB) (int, error) {
	var found int
	var err error
	if gdb.Name() == string(DialectPostgres) {
		if !gdb.Migrator().HasTable(&Setting{}) {
			return 0, nil
		}
		var setting Setting
		err = gdb.Where("key = ?", postgresSchemaVersionKey).Limit(1).Find(&setting).Error
		if err == nil && setting.Value != "" {
			found, err = strconv.Atoi(setting.Value)
		}
	} else {
		err = gdb.Raw("PRAGMA user_version").Scan(&found).Error
	}
	if err != nil {
		return 0, fmt.Errorf("read database schema version: %w", err)
	}
	if found > databaseSchemaVersion {
		return 0, fmt.Errorf("database schema version %d is newer than this build supports (%d)", found, databaseSchemaVersion)
	}
	return found, nil
}

// preMigrate applies structural changes AutoMigrate cannot express, chiefly
// column renames and the data cleanups a new constraint needs before it can be
// added. It must run before AutoMigrate so a renamed column is not re-added
// under its new name alongside the old one, and so AutoMigrate never tries to
// build a unique index over data that violates it. Each step is guarded so a
// fresh database and an already-migrated database are both no-ops. A failure is
// fatal: proceeding would add a new column alongside the old one and strand its
// data, or leave AutoMigrate to fail on the index it cannot build.
func preMigrate(gdb *gorm.DB) error {
	if err := migrateSBOMPackageRepositoryColumn(gdb); err != nil {
		return err
	}
	m := gdb.Migrator()
	// FindingReference gained a unique (finding_id, url) index. Databases
	// written before AddFindingReference deduplicated (#519, #865) can hold
	// several rows for one URL, so the duplicates are collapsed and the index
	// is created together here, ahead of the AutoMigrate that would otherwise
	// have built it. Gated on the index's absence so this is a true one-shot
	// migration: once it exists there can be no duplicates left to find, so
	// rescanning the table on every boot would be wasted work.
	if m.HasTable(&FindingReference{}) && !m.HasIndex(&FindingReference{}, findingRefURLIndex) {
		if err := mergeAndIndexFindingReferences(gdb, findingRefMergeBatch); err != nil {
			return fmt.Errorf("merge duplicate finding references: %w", err)
		}
	}
	return nil
}

const repositoryOriginBackfillKey = "repository_origin_backfilled"

// ensureRepositoryOriginBackfill runs the origin backfill once. The settings
// marker, not the column, records completion so a failed backfill is retried
// on the next start.
func ensureRepositoryOriginBackfill(gdb *gorm.DB) error {
	var n int64
	if err := gdb.Model(&Setting{}).Where("key = ?", repositoryOriginBackfillKey).Count(&n).Error; err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	return gdb.Transaction(func(tx *gorm.DB) error {
		if err := backfillRepositoryOrigin(tx); err != nil {
			return err
		}
		return SetSetting(tx, repositoryOriginBackfillKey, "1")
	})
}

func backfillRepositoryOrigin(gdb *gorm.DB) error {
	err := gdb.Exec(`UPDATE repositories SET origin = 'dependency'
WHERE NOT EXISTS (SELECT 1 FROM scans WHERE scans.repository_id = repositories.id)
AND NOT EXISTS (SELECT 1 FROM findings WHERE findings.repository_id = repositories.id)
AND EXISTS (
  SELECT 1 FROM sbom_packages
  JOIN sbom_uploads ON sbom_uploads.id = sbom_packages.sbom_upload_id
  WHERE sbom_packages.source_repository_id = repositories.id
  AND (sbom_uploads.origin = 'generated' OR sbom_packages.scope = 'transitive'))`).Error
	if err != nil {
		return fmt.Errorf("backfill repository origin: %w", err)
	}
	return nil
}

// SBOMPackage.RepositoryID became SourceRepositoryID when SBOMUpload gained
// its own RepositoryID pointing in the opposite direction.
func migrateSBOMPackageRepositoryColumn(gdb *gorm.DB) error {
	m := gdb.Migrator()
	if !m.HasTable(&SBOMPackage{}) || !m.HasColumn(&SBOMPackage{}, "repository_id") {
		return nil
	}
	if !m.HasColumn(&SBOMPackage{}, "source_repository_id") {
		if err := m.RenameColumn(&SBOMPackage{}, "repository_id", "source_repository_id"); err != nil {
			return fmt.Errorf("rename sbom_packages.repository_id: %w", err)
		}
		return nil
	}
	return gdb.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec(`UPDATE sbom_packages SET source_repository_id = repository_id WHERE repository_id IS NOT NULL`).Error; err != nil {
			return fmt.Errorf("merge sbom package repository ids: %w", err)
		}
		m := tx.Migrator()
		if m.HasConstraint(&SBOMPackage{}, "fk_sbom_packages_repository") {
			if err := m.DropConstraint(&SBOMPackage{}, "fk_sbom_packages_repository"); err != nil {
				return fmt.Errorf("drop sbom package repository constraint: %w", err)
			}
		}
		if m.HasIndex(&SBOMPackage{}, "idx_sbom_packages_repository_id") {
			if err := m.DropIndex(&SBOMPackage{}, "idx_sbom_packages_repository_id"); err != nil {
				return fmt.Errorf("drop sbom package repository index: %w", err)
			}
		}
		if err := m.DropColumn(&SBOMPackage{}, "repository_id"); err != nil {
			return fmt.Errorf("drop sbom_packages.repository_id: %w", err)
		}
		return nil
	})
}

// findingRefURLIndex is the unique (finding_id, url) index declared on
// FindingReference, named here so preMigrate can ask whether it exists yet.
const findingRefURLIndex = "idx_finding_ref_url"

// findingRefMergeBatch bounds how many findings one merge pass holds in memory
// and how many ids one delete binds. The work is keyed by finding, so paging on
// finding_id never splits a group across batches. It is passed in rather than
// read from here so a test can force the paging a production-sized batch would
// never reach.
const findingRefMergeBatch = 500

// mergeAndIndexFindingReferences collapses every (finding_id, url) group in
// finding_references down to one row then creates the unique index over the
// result, both in one transaction.
//
// The lowest id in a group survives, which keeps the reference a finding page
// has always shown and makes the merge deterministic: the same database always
// produces the same rows, whatever order the duplicates were written in. The
// survivor absorbs any tags and summary it is missing from the rows being
// removed, oldest first, so metadata a later duplicate carried is not lost with
// the row that carried it. Values already on the survivor always win; the merge
// never overwrites one reference's metadata with another's.
//
// URLs are trimmed as they are grouped, because AddFindingReference trims
// before it looks a row up: a stored " https://x " would never match a write of
// "https://x" and the index would happily keep both, leaving exactly the
// duplicate this migration exists to remove. Tags and summary are trimmed on
// the survivor for the same reason, to leave every row in the shape the helper
// writes today. A row whose URL is blank once trimmed is deleted rather than
// kept, since it points nowhere and no writer can produce one any more.
//
// The merge and the index creation are one unit of work, which is what makes
// the repair safe to interrupt. Leaving the index to AutoMigrate would commit
// the deletions first and build the index in a later statement, so a schema
// step that failed in between would return an error from Open having already
// dropped rows the operator cannot get back. The index is the only reason those
// rows were removed: either the table ends up collapsed and constrained, or it
// ends up untouched. SQLite rolls DDL back with the rest of a transaction, so a
// CREATE INDEX that fails takes the deletes with it. AutoMigrate then finds the
// index already present and has nothing left to do for this table.
func mergeAndIndexFindingReferences(gdb *gorm.DB, batch int) error {
	return gdb.Transaction(func(tx *gorm.DB) error {
		if err := mergeFindingReferences(tx, batch); err != nil {
			return err
		}
		if err := tx.Migrator().CreateIndex(&FindingReference{}, findingRefURLIndex); err != nil {
			return fmt.Errorf("create %s: %w", findingRefURLIndex, err)
		}
		return nil
	})
}

// mergeFindingReferences pages through the findings that own references and
// collapses each page. The caller owns the transaction.
func mergeFindingReferences(tx *gorm.DB, batch int) error {
	var after uint
	for {
		var findingIDs []uint
		err := tx.Model(&FindingReference{}).
			Where("finding_id > ?", after).
			Distinct().Order("finding_id").Limit(batch).
			Pluck("finding_id", &findingIDs).Error
		if err != nil {
			return fmt.Errorf("page finding ids: %w", err)
		}
		if len(findingIDs) == 0 {
			return nil
		}
		if err := mergeFindingReferencePage(tx, findingIDs, batch); err != nil {
			return err
		}
		after = findingIDs[len(findingIDs)-1]
	}
}

// mergeFindingReferencePage merges the references of one page of findings.
func mergeFindingReferencePage(tx *gorm.DB, findingIDs []uint, batch int) error {
	var rows []FindingReference
	err := tx.Select("id", "finding_id", "url", "tags", "summary").
		Where("finding_id IN ?", findingIDs).
		Order("finding_id, id").Find(&rows).Error
	if err != nil {
		return fmt.Errorf("load references: %w", err)
	}
	survivors, drop := planFindingReferenceMerge(rows)
	for _, s := range survivors {
		update := map[string]any{"url": s.URL, "tags": s.Tags, "summary": s.Summary}
		if err := tx.Model(&FindingReference{}).Where("id = ?", s.ID).Updates(update).Error; err != nil {
			return fmt.Errorf("update reference %d: %w", s.ID, err)
		}
	}
	for chunk := range slices.Chunk(drop, batch) {
		if err := tx.Where("id IN ?", chunk).Delete(&FindingReference{}).Error; err != nil {
			return fmt.Errorf("delete duplicate references: %w", err)
		}
	}
	return nil
}

// planFindingReferenceMerge decides what one page of references collapses to.
// It returns the surviving rows whose stored values need rewriting, in their
// merged form, plus the ids to delete: the duplicates of a URL, plus any row
// left with no URL at all. A row already in its final shape appears in neither,
// so an install with nothing to fix issues no writes.
//
// rows must be ordered by (finding_id, id) so the lowest id in each group is
// seen first and the metadata backfill runs oldest to newest.
func planFindingReferenceMerge(rows []FindingReference) (survivors []FindingReference, drop []uint) {
	type groupKey struct {
		findingID uint
		url       string
	}
	type group struct {
		merged  FindingReference
		changed bool
	}
	groups := make([]*group, 0, len(rows))
	index := make(map[groupKey]*group, len(rows))
	for _, row := range rows {
		url := strings.TrimSpace(row.URL)
		if url == "" {
			drop = append(drop, row.ID)
			continue
		}
		key := groupKey{findingID: row.FindingID, url: url}
		g, seen := index[key]
		if !seen {
			merged := FindingReference{
				ID:        row.ID,
				FindingID: row.FindingID,
				URL:       url,
				Tags:      strings.TrimSpace(row.Tags),
				Summary:   strings.TrimSpace(row.Summary),
			}
			g = &group{
				merged:  merged,
				changed: merged.URL != row.URL || merged.Tags != row.Tags || merged.Summary != row.Summary,
			}
			groups = append(groups, g)
			index[key] = g
			continue
		}
		drop = append(drop, row.ID)
		if tags := strings.TrimSpace(row.Tags); g.merged.Tags == "" && tags != "" {
			g.merged.Tags = tags
			g.changed = true
		}
		if summary := strings.TrimSpace(row.Summary); g.merged.Summary == "" && summary != "" {
			g.merged.Summary = summary
			g.changed = true
		}
	}
	for _, g := range groups {
		if g.changed {
			survivors = append(survivors, g.merged)
		}
	}
	return survivors, drop
}

// Snapshot writes a consistent copy of the SQLite database at src to dest
// using VACUUM INTO. Unlike Open it neither migrates nor otherwise writes to
// src, so a backup never mutates the live database, and it takes only a read
// lock so it is safe to run while scrutineer is serving. WAL frames not yet
// checkpointed are included, so the snapshot is complete even mid-scan.
//
// dest must not already exist: the modernc driver's VACUUM INTO overwrites a
// target file rather than refusing it (unlike upstream SQLite), which would
// leave trailing bytes from a larger prior file, so Snapshot guards the case
// itself. The parent directory of dest must exist.
//
// dest is created 0600 before VACUUM INTO writes to it, so the sensitive
// snapshot bytes are never readable at the process umask default. The modernc
// driver overwrites the empty file in place.
func Snapshot(src, dest string) (retErr error) {
	if dest == ":memory:" {
		return fmt.Errorf("in-memory destinations are not supported: %s", dest)
	}
	// The modernc driver enables URI filenames, so VACUUM INTO would resolve
	// a "file:" dest to the URI target rather than the literal path OpenFile
	// creates below, and the snapshot would land at the umask default.
	if strings.HasPrefix(dest, "file:") {
		return fmt.Errorf("URI destinations are not supported: %s", dest)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, snapshotFilePerm)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("destination already exists: %s", dest)
		}
		return err
	}
	_ = f.Close()
	defer func() {
		if retErr != nil {
			_ = os.Remove(dest)
		}
	}()
	gdb, err := gorm.Open(sqlite.Open(src), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	sqldb, err := gdb.DB()
	if err != nil {
		return err
	}
	defer func() { _ = sqldb.Close() }()
	// Pin one connection so the busy_timeout pragma and VACUUM INTO share it
	// (a pooled Exec could otherwise land the VACUUM on a connection without
	// the pragma). The timeout matches Open so a snapshot taken while the
	// server writes waits out a transient lock (e.g. a checkpoint) rather
	// than failing with SQLITE_BUSY.
	ctx := context.Background()
	conn, err := sqldb.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=5000"); err != nil {
		return fmt.Errorf("pragma: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		return fmt.Errorf("vacuum into %s: %w", dest, err)
	}
	return nil
}

const snapshotFilePerm = 0o600

const (
	SBOMOriginUploaded  = "uploaded"
	SBOMOriginGenerated = "generated"
)

// SBOMUpload is one CycloneDX or SPDX document. Origin distinguishes a
// document a user uploaded from one the dependencies scan generated for a
// repository at a specific commit. Packages are replaced wholesale on
// re-upload (cascade delete) but the resolved Repository rows survive so
// prior scan results stay attached.
type SBOMUpload struct {
	ID uint `gorm:"primarykey"`

	Name        string
	Filename    string
	Format      string
	SpecVersion string
	// Raw holds the document bytes for uploaded origin so the operator can
	// re-download exactly what was submitted. Generated snapshots leave it
	// nil since retaining every historical CycloneDX document per repository
	// is not worth the storage.
	Raw []byte

	// Origin is SBOMOriginUploaded or SBOMOriginGenerated. The default keeps
	// rows created before the column existed classified as uploads.
	Origin string `gorm:"index;not null;default:uploaded"`
	// RepositoryID and Commit identify the scanned repository and revision
	// for a generated snapshot. Nil for uploads.
	RepositoryID *uint `gorm:"index:idx_sbom_uploads_repo_current"`
	Repository   *Repository
	ScanID       *uint `gorm:"index"`
	Commit       string
	// Current marks the newest successful generated snapshot for
	// RepositoryID. Portfolio queries filter on it so they read one row per
	// repository without a per-repo subquery. The dependencies parser moves
	// the flag inside the same transaction that writes the new snapshot.
	Current bool `gorm:"index:idx_sbom_uploads_repo_current"`

	PackageCount int
	// ImportPending is true after a newly parsed upload and until the operator
	// confirms repository resolution. False preserves the previous behaviour
	// for uploads created before the confirmation step was introduced.
	ImportPending bool          `gorm:"not null;default:false"`
	Packages      []SBOMPackage `gorm:"constraint:OnDelete:CASCADE"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// SBOMPackage is one component listed in an upload. SourceRepositoryID is set
// asynchronously once the PURL has been resolved to the repository that
// publishes the package and a triage scan enqueued; until then it is nil.
// It is distinct from SBOMUpload.RepositoryID, which for a generated
// snapshot points at the repository whose dependencies were scanned.
type SBOMPackage struct {
	ID           uint `gorm:"primarykey"`
	SBOMUploadID uint `gorm:"index;not null"`

	Name      string
	Version   string
	PURL      string `gorm:"index"`
	Ecosystem string
	License   string
	// Scope is "direct" when the SBOM's dependency graph lists this
	// package as a dependency of the root component, "transitive" when it
	// only appears via another package, and "" when the document had no
	// dependency graph to derive it from.
	Scope string `gorm:"index"`

	SourceRepositoryID *uint `gorm:"index"`
	SourceRepository   *Repository
	ResolveError       string

	CreatedAt time.Time
}

// CNA is a CVE Numbering Authority from the public cve.org partner list.
// Stored so the disclosure workflow can route a finding to the CNA whose
// scope covers the project rather than (or in addition to) the maintainer.
// Scope is the free-text coverage description as published; matching a
// repo to a CNA is left to a skill since scopes are prose, not patterns.
type CNA struct {
	ID uint `gorm:"primarykey"`

	ShortName    string `gorm:"uniqueIndex;not null"`
	CNAID        string `gorm:"index"`
	Organization string
	Scope        string `gorm:"type:text"`
	Email        string
	ContactURL   string
	PolicyURL    string
	AdvisoryURL  string
	Root         string
	Types        string
	Country      string
	Metadata     string `gorm:"type:text"`

	FetchedAt *time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ComplianceControl is one OpenSSF Baseline control verdict from the latest
// compliance run on a repository. The repository's set is replaced wholesale
// on each run; Repository.BaselineLevel is derived from it at write time.
type ComplianceControl struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`
	ScanID       uint `gorm:"index"`
	// ControlID is the Baseline identifier, e.g. "OSPS-AC-01.01"; the
	// category is its second segment.
	ControlID string `gorm:"not null"`
	Level     int
	// Status is one of ComplianceStatuses. PENDING_LLM means darnit deferred
	// the control to LLM analysis and the agent left it unresolved.
	Status  string `gorm:"index"`
	Details string `gorm:"type:text"`
	// Source is "darnit" when the verdict is the tool's own and "agent" when
	// the scan's model resolved a control darnit had deferred or could not
	// verify.
	Source    string
	CreatedAt time.Time
}

// ComplianceStatuses is the closed set a ComplianceControl.Status may take,
// mirroring darnit's sieve result statuses.
var ComplianceStatuses = map[string]bool{
	"PASS": true, "FAIL": true, "WARN": true, "NA": true, "ERROR": true, "PENDING_LLM": true,
}

// Subproject is a scannable unit the subprojects skill discovered inside
// a repository. One Repository has many Subprojects; each Scan may refer
// to one of them through Scan.SubPath. Rows are rewritten in full when
// the subprojects skill re-runs, mirroring Package/Advisory semantics.
type Subproject struct {
	ID           uint `gorm:"primarykey"`
	RepositoryID uint `gorm:"index;not null"`

	// Path is relative to the clone root. "." identifies a root package;
	// its scans use the empty SubPath shared by repository-wide scans.
	Path string `gorm:"not null"`
	// Name is a short human label ("airflow-core", "cli", ...). Falls
	// back to the last segment of Path when the skill cannot infer one.
	Name string
	// Kind is the detected flavour: go-module, npm-workspace,
	// python-package, rust-crate, composer-package, monorepo-root, etc.
	// Free-form — the UI just renders it as a badge.
	Kind        string `gorm:"index"`
	Description string `gorm:"type:text"`

	// DisclosureChannel is the preferred vector for reporting a vulnerability
	// in this specific sub-package — an email, GHSA URL, registry owner
	// handle, or SECURITY.md URL. Written by the attribution reconcile /
	// maintainers skill from this sub-package's registry ownership; the
	// disclose flow prefers it over Repository.DisclosureChannel for a
	// finding scoped to this subproject. Empty falls back to the repo channel.
	DisclosureChannel string

	CreatedAt time.Time
	UpdatedAt time.Time
}

func (s Subproject) ScanSubPath() string {
	if s.Path == "." {
		return ""
	}
	return s.Path
}

// EnsureSubproject records a monorepo sub-package an operator submitted
// directly (repo#sub/dir) so it is a first-class entity immediately, without
// waiting for the subprojects skill to discover it. Keyed on
// (repository_id, path): an existing row — e.g. one the skill already
// enriched — is left untouched; a new row is seeded with a Name derived from
// the last path segment. Path is trimmed; an empty path is a no-op. The
// caller is expected to have already validated the path (worker.CleanSubPath).
func EnsureSubproject(gdb *gorm.DB, repoID uint, subPath string) error {
	subPath = strings.Trim(subPath, "/ \t\n")
	if subPath == "" {
		return nil
	}
	name := subPath
	if i := strings.LastIndex(subPath, "/"); i >= 0 && i+1 < len(subPath) {
		name = subPath[i+1:]
	}
	sub := Subproject{RepositoryID: repoID, Path: subPath}
	return gdb.Where(Subproject{RepositoryID: repoID, Path: subPath}).
		Attrs(Subproject{Name: name}).
		FirstOrCreate(&sub).Error
}

// EffectiveDisclosureChannel returns the disclosure channel to use for a
// finding: the finding's sub-package channel when the finding is scoped to a
// Subproject that has one set, otherwise the repository channel. A monorepo can
// thus route each sub-package's reports to its own maintainers, while a
// single-package repo (no sub-path, or no per-subproject channel) behaves
// exactly as before. Empty when neither is set.
func EffectiveDisclosureChannel(gdb *gorm.DB, repoID uint, subPath string) string {
	if subPath == "" {
		subPath = "."
	}
	var sub Subproject
	if err := gdb.Where("repository_id = ? AND path = ?", repoID, subPath).First(&sub).Error; err == nil && sub.DisclosureChannel != "" {
		return sub.DisclosureChannel
	}
	var repo Repository
	if err := gdb.Select("disclosure_channel").First(&repo, repoID).Error; err != nil {
		return ""
	}
	return repo.DisclosureChannel
}

func BackfillStatusPriority(gdb *gorm.DB) {
	gdb.Exec(`UPDATE scans SET status_priority = 0 WHERE status = 'running' AND (status_priority IS NULL OR status_priority != 0)`)
	gdb.Exec(`UPDATE scans SET status_priority = 1 WHERE status = 'queued' AND (status_priority IS NULL OR status_priority != 1)`)
	gdb.Exec(`UPDATE scans SET status_priority = 2 WHERE status = 'paused' AND (status_priority IS NULL OR status_priority != 2)`)
	gdb.Exec(`UPDATE scans SET status_priority = 3 WHERE status NOT IN ('running', 'queued', 'paused') AND (status_priority IS NULL OR status_priority != 3)`)
}

// BackfillFindingRepository copies the columns denormalized from Scan
// (RepositoryID, Commit, Model) onto Finding rows that still have them
// empty. Used on first boot after adding each denormalized column so
// existing findings pick up the value from their producing scan. A
// finding whose producing scan itself predates Scan.Model stays empty:
// the model genuinely was not recorded.
func BackfillFindingRepository(gdb *gorm.DB) {
	gdb.Exec(`
		UPDATE findings
		SET repository_id = (
			SELECT repository_id FROM scans WHERE scans.id = findings.scan_id
		)
		WHERE (repository_id IS NULL OR repository_id = 0)
	`)
	gdb.Exec(`
		UPDATE findings
		SET "commit" = (
			SELECT "commit" FROM scans WHERE scans.id = findings.scan_id
		)
		WHERE "commit" IS NULL OR "commit" = ''
	`)
	gdb.Exec(`
		UPDATE findings
		SET model = (
			SELECT model FROM scans WHERE scans.id = findings.scan_id
		)
		WHERE (model IS NULL OR model = '')
		  AND (
			SELECT model FROM scans WHERE scans.id = findings.scan_id
		  ) IS NOT NULL
	`)
}

// BackfillFindings re-parses stored report JSON to fill columns that were
// added after the findings were originally created. Safe to call repeatedly;
// only touches rows with empty values.
func BackfillFindings(gdb *gorm.DB) {
	var scans []Scan
	gdb.Where("kind = 'claude' AND status = 'done' AND report != ''").Find(&scans)
	for _, s := range scans {
		var report struct {
			Findings []struct {
				ID    string   `json:"id"`
				Sinks []string `json:"sinks"`
			} `json:"findings"`
		}
		if json.Unmarshal([]byte(s.Report), &report) != nil {
			continue
		}
		for _, f := range report.Findings {
			sinks := strings.Join(f.Sinks, ", ")
			if sinks != "" {
				gdb.Model(&Finding{}).
					Where("scan_id = ? AND finding_id = ? AND (sinks = '' OR sinks IS NULL)", s.ID, f.ID).
					Update("sinks", sinks)
			}
		}
	}
}

// SweepRunning marks any scans still flagged running as failed. Call once at
// startup: a running row with no worker attached means the previous process
// died mid-job and the UI would otherwise show a spinner forever.
func SweepRunning(gdb *gorm.DB) error {
	return gdb.Model(&Scan{}).
		Where("status = ?", ScanRunning).
		Updates(map[string]any{
			"status":      ScanFailed,
			"error":       "server restarted during run",
			"finished_at": new(time.Now()),
			"api_token":   "",
		}).Error
}
