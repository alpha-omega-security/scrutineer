// Package worker holds the queue handler that runs skill scans. Jobs are
// dispatched by name through goqite; every scan is a skill-driven scan.
package worker

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"scrutineer/internal/db"
	"scrutineer/internal/queue"
)

const (
	JobSkill    = "skill"
	JobExposure = "exposure"

	PrioScan     = 0
	PrioFinding  = 2
	PrioTool     = 5
	PrioFastTool = 8
	PrioMetadata = 10
)

// DefaultScanTimeout is the wall-clock limit applied to each scan when no
// override is configured. Model-backed audits on large repos rarely need
// more than this; a scan that does is almost always wedged.
const DefaultScanTimeout = time.Hour

// DefaultScanMemoryMiB is the default RSS memory limit for a reproduction
const DefaultScanMemoryMiB = 4096

// DefaultScanDiskMiB is the default disk limit for a reproduction
const DefaultScanDiskMiB = 2048

// Prereq gate defaults. A skill declaring scrutineer.requires has its
// dispatch deferred when any listed upstream scan is enqueued but not
// yet done; the queue message is re-published with the delay doubling
// from DefaultPrereqRetryDelay up to MaxPrereqRetryDelay, for up to
// DefaultMaxPrereqAttempts attempts. With the defaults that spans
// roughly 90 minutes of wall clock — enough for an hour-scale prereq
// scan to finish under runner contention — before the scan fails with
// a "prereqs not satisfied" error.
const (
	DefaultPrereqRetryDelay  = 30 * time.Second
	MaxPrereqRetryDelay      = 5 * time.Minute
	DefaultMaxPrereqAttempts = 20
)

// defaultLogFlushInterval bounds how long a scan's log can lag behind the
// in-memory accumulator. Each emitted event used to UPDATE the whole
// scans.log TEXT column, so a token-heavy scan fired thousands of full
// rewrites; batching to once every couple of seconds collapses that to a
// trickle. Real-time UI updates flow through publish() on every event and
// are independent of this cadence; wrap()'s closing Save flushes the
// final buffered tail regardless of how long ago the last write was.
const defaultLogFlushInterval = 2 * time.Second

type Worker struct {
	DB      *gorm.DB
	Log     *slog.Logger
	DataDir string // workspace root for clones
	APIBase string // base URL for the scrutineer skill API (http://host:port/api)
	ForkOrg string // github org the fork skill targets; empty disables it
	// MetadataDir is the directory in a staging repo where scrutineer
	// keeps per-project metadata. Empty means the worker substitutes
	// the default, `.scrutineer/`, when staging the skill context.
	MetadataDir string
	Runner      SkillRunner
	// FullClone applies the global -clone full setting to skill workspaces.
	FullClone bool
	// SubmoduleCredentialURLs lists URL prefixes whose submodules are fetched
	// with the host's git credential helper.
	SubmoduleCredentialURLs []string
	OnEvent                 func(scanID, repoID uint, name, data string) // optional SSE bridge
	// OnFindingCreated, when non-nil, is called after a findings-emitting
	// scan persists a fresh Finding row. The web layer wires it up to
	// auto-enqueue a revalidate scan over High/Critical findings from
	// security-deep-dive. The worker has no queue access of its own;
	// this callback is the seam.
	OnFindingCreated func(scan *db.Scan, finding *db.Finding)
	// OnRevalidateVerdict, when non-nil, is called after parseRevalidateOutput
	// applies a verdict to a finding. The web layer wires it up to enqueue a
	// critic for every true positive and verify for High/Critical true
	// positives. severity is the post-adjustment severity: revalidate may have
	// rated the finding lower than the original claim, and downstream gates use
	// the revised value.
	OnRevalidateVerdict func(scan *db.Scan, finding *db.Finding, verdict, severity string)
	// OnScanFinalized, when non-nil, is called once after a scan finishes its
	// analysis with findings committed and the worker has no further writes
	// to make for the scan — that is, ScanDone or a fail_on-threshold
	// failure (which still persists findings). Named "finalized" rather than
	// "done" precisely because it also fires on that failure path. The web
	// layer wires it up to auto-enqueue a repository-scoped finding-dedup
	// pass after a security-deep-dive run adds new findings to a repo that
	// already holds other non-scanner findings. Firing post-commit means the
	// dedup run sees the full finding set, and the worker has no queue access
	// of its own so this callback is the seam.
	OnScanFinalized func(scan *db.Scan)
	// OnScanGroupSettled, when non-nil, is called for a scan launched as part
	// of a batch (non-empty ScanGroup) that reached a terminal state without
	// OnScanFinalized firing — a timeout, a cancel or a runner error. It
	// exists so a consumer that waits for a whole cohort to drain still hears
	// about the siblings that produced nothing: the last scan home decides
	// for the batch, and which one that is has nothing to do with whether it
	// succeeded. Exactly one of OnScanFinalized and OnScanGroupSettled fires
	// per scan, so a consumer wired to both is not called twice.
	OnScanGroupSettled func(scan *db.Scan)
	// OnScanFailed, when non-nil, is called after a terminal failed scan has
	// been persisted. Unlike OnScanFinalized it covers runner errors and
	// timeouts, which do not have a committed analysis result.
	OnScanFailed  func(scan *db.Scan)
	ScanTimeout   time.Duration
	ScanMemoryMiB int
	ScanDiskMiB   int
	// AutoRejectMissedCount is the threshold of consecutive missed rescans at
	// which an open finding is automatically transitioned to 'rejected'.
	// 0 means disabled.
	AutoRejectMissedCount int

	// SubprojectScope is the instance-default workspace-staging mode for a
	// subproject-scoped scan: "hard" stages only the sub-folder; "soft"/""
	// stages the whole clone with the sub-path as an advisory hint. A scan's
	// own Scan.ScopeMode overrides it. See config.SubprojectScope. (The CLI's
	// -subproject-scope flag defaults this to "hard"; the empty field here is
	// soft, which only a programmatically-constructed worker sees.)
	SubprojectScope string
	// MonorepoAttribution enables per-subproject attribution of registry data
	// (packages, advisories, maintainers, disclosure channel) matched by
	// manifest name. Off keeps the pre-monorepo repo-wide behaviour. See
	// config.MonorepoAttribution.
	MonorepoAttribution bool

	// Queue is the queue this worker is registered on. Required for the
	// prereq gate to re-enqueue a scan whose upstream skills have not yet
	// completed. Register() sets it from its argument so callers do not
	// need to wire it twice.
	Queue *queue.Queue

	// PrereqRetryDelay and MaxPrereqAttempts override the prereq-gate
	// defaults. Tests set these to keep gate behaviour deterministic
	// without the production backoff. Zero falls through to the consts.
	PrereqRetryDelay  time.Duration
	MaxPrereqAttempts int
	// SchemaStrict makes a report.json that fails validation against the
	// skill's schema.json fail the scan. When false the validator output
	// is emitted to the log and the kind-specific parser still runs.
	SchemaStrict bool
	// CandidateExperiments are the validated candidate_experiments entries,
	// keyed by name. The web layer reads them through its Worker.
	CandidateExperiments map[string]CandidateExperiment

	mu      sync.Mutex
	running map[uint]*runningScan

	// cacheMu serialises clone/fetch on the per-URL repo and dependent
	// caches. One Mutex per URL keeps two scans from racing inside the
	// same physical dir while leaving scans of different URLs free to
	// run in parallel.
	cacheMu sync.Map
	// ossScannerFetched records when each OSS Scanner registry URL was last
	// fetched so verify scans reuse a recent clone.
	ossScannerFetched sync.Map

	// PrepareRepoSrc overrides the default per-URL repo-cache populate
	// step in doSkill. Tests set it to skip the network; production
	// leaves it nil and falls through to prepareRepoSrc.
	PrepareRepoSrc            func(ctx context.Context, url, ref, workRoot string, emit func(Event)) (string, error)
	PrepareRepoSrcWithOptions func(
		ctx context.Context,
		url, ref, workRoot string,
		options RepoSrcOptions,
		emit func(Event),
	) (string, error)

	// RefreshEcosystemsCache, when non-nil, runs the stale-only ecosyste.ms
	// cache refresh at scan start so rescans see fresh-enough data.
	// main wires it to RefreshEcosystems, and leaves it nil under
	// `ecosystems_enrichment: false` so a scan makes no ecosyste.ms call at
	// all; tests leave it nil so scans stay hermetic. Best-effort: errors are
	// logged, never fail the scan.
	RefreshEcosystemsCache func(ctx context.Context, repoID uint) error

	// OSSScannerRegistry is the git URL of the Anthropic OSS Scanner registry.
	// Empty disables the lookup. Best-effort: a failed fetch never fails a scan.
	OSSScannerRegistry string
	// PrepareOSSScannerRegistry overrides fetching the registry clone. Tests
	// set it to a fixture directory; nil uses the shared clone cache.
	PrepareOSSScannerRegistry func(ctx context.Context, url string, emit func(Event)) (string, error)

	// VIDCommand overrides the vid binary name for computeVID. Tests
	// point it at a stub; empty falls through to "vid" on PATH.
	VIDCommand string

	// vidMissingOnce gates the missing-binary warning so a deployment
	// without vid on PATH logs it once, not once per finding.
	vidMissingOnce sync.Once
	// BackendPreflight enables opt-in cached live model probes for skill runs.
	BackendPreflight *BackendPreflightCache

	// LogFlushInterval overrides defaultLogFlushInterval. Tests set it to
	// a tiny or huge value to assert flush behaviour without sleeping.
	// Zero falls through to the const default.
	LogFlushInterval time.Duration

	// AutoResumeBuffer is added to the reset timestamp before the worker
	// resumes paused scans. Zero falls through to the default buffer.
	AutoResumeBuffer time.Duration
	// AutoResumeRetryDelay backs off retry attempts when a due auto-resume
	// cannot re-enqueue one or more scans. Zero falls through to the default.
	AutoResumeRetryDelay time.Duration
	// MaxRateLimitAutoResumeDelay bounds provider reset times accepted for
	// automatic resume. A reset farther out is treated as unreliable and leaves
	// the batch paused for manual operator action.
	MaxRateLimitAutoResumeDelay time.Duration
	// DowngradeOnOverage falls the model tier back from max/high to the mid tier
	// for newly enqueued scans while the subscription is past its included quota
	// (on overage), restoring it when the window resets. Off by default; only a
	// subscription token reports overage, so it is inert on an API key.
	DowngradeOnOverage bool
	PauseOnOverage     bool
	// Serializes policy-pause writes and auto-resume, not ordinary scan work.
	overageMu sync.Mutex
	// Now overrides time.Now in tests.
	Now func() time.Time

	// groups tracks live spend for scans under a shared group budget.
	groups groupSpend

	autoResumeMu    sync.Mutex
	autoResumeTimer *time.Timer
	autoResumeAt    time.Time

	// rlStatus holds the latest in-memory rate_limit_event per window type.
	rlStatusMu sync.Mutex
	rlStatus   map[string]RateLimitInfo
	// Restored at startup alongside the account-resume timer; guarded by rlStatusMu.
	persistedOverageHold  bool
	persistedOverageReset *time.Time
}

// recordRateLimit stores the latest rate-limit status for its window type and,
// when the overage fallback is enabled, logs the transition into or out of
// overage so the switch to/from the mid tier is visible in the log.
func (w *Worker) recordRateLimit(info RateLimitInfo) {
	if info.Type == "" {
		return
	}
	w.rlStatusMu.Lock()
	if w.rlStatus == nil {
		w.rlStatus = map[string]RateLimitInfo{}
	}
	before := w.onOverageLocked()
	w.rlStatus[info.Type] = info
	after := w.onOverageLocked()
	w.rlStatusMu.Unlock()
	if w.PauseOnOverage {
		w.applyOveragePolicy(before)
	}
	if w.DowngradeOnOverage && !w.PauseOnOverage && before != after && w.Log != nil {
		if after {
			w.Log.Info("model overage fallback engaged: account on overage, new scans use the mid tier")
		} else {
			w.Log.Info("model overage fallback lifted: overage cleared, new scans use the max/high tier again")
		}
	}
}

// RateLimitStatus returns a snapshot of the latest rate-limit status per window,
// for the usage page. Empty when no subscription rate_limit_event has been seen
// (fresh process, or an API-key account that does not report them).
func (w *Worker) RateLimitStatus() []RateLimitInfo {
	if w == nil {
		return nil
	}
	w.rlStatusMu.Lock()
	defer w.rlStatusMu.Unlock()
	out := make([]RateLimitInfo, 0, len(w.rlStatus))
	for _, v := range w.rlStatus {
		out = append(out, v)
	}
	return out
}

// onOverageLocked reports whether any tracked window is currently on overage
// (past the included quota) with an unexpired reset, or with no reset timestamp
// (unknown reset). Caller holds rlStatusMu.
func (w *Worker) onOverageLocked() bool {
	now := w.now().UTC()
	for _, info := range w.rlStatus {
		if info.IsUsingOverage {
			if t := info.ResetTime(); t == nil || t.After(now) {
				return true
			}
		}
	}
	return false
}

// OnOverage reports whether the Claude account is currently past its included
// subscription quota (any tracked window isUsingOverage with an unexpired reset
// or no reset timestamp). An API-key account never reports overage, so this stays false there.
func (w *Worker) OnOverage() bool {
	if w == nil {
		return false
	}
	w.rlStatusMu.Lock()
	defer w.rlStatusMu.Unlock()
	return w.onOverageLocked()
}

// ShouldDowngradeModel reports whether the max/high-to-mid overage fallback is
// both enabled and currently active. The web layer calls it at enqueue to rewrite
// max/high tier preferences to mid, and to surface the fallback banner.
func (w *Worker) ShouldDowngradeModel() bool {
	return w != nil && !w.PauseOnOverage && w.DowngradeOnOverage && w.OnOverage()
}

func (w *Worker) logFlushInterval() time.Duration {
	if w.LogFlushInterval > 0 {
		return w.LogFlushInterval
	}
	return defaultLogFlushInterval
}

func (w *Worker) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

const (
	defaultAutoResumeBuffer     = 5 * time.Second
	defaultAutoResumeRetryDelay = 30 * time.Second
	// defaultMaxRateLimitAutoResumeAge bounds how far out a reported reset can
	// be before it is treated as unreliable. Anthropic subscription windows are
	// five-hour and seven-day, so allow a little over a week.
	defaultMaxRateLimitAutoResumeAge = 8 * 24 * time.Hour
)

func (w *Worker) autoResumeBuffer() time.Duration {
	if w.AutoResumeBuffer > 0 {
		return w.AutoResumeBuffer
	}
	return defaultAutoResumeBuffer
}

func (w *Worker) autoResumeRetryDelay() time.Duration {
	if w.AutoResumeRetryDelay > 0 {
		return w.AutoResumeRetryDelay
	}
	return defaultAutoResumeRetryDelay
}

func (w *Worker) maxRateLimitAutoResumeDelay() time.Duration {
	if w.MaxRateLimitAutoResumeDelay > 0 {
		return w.MaxRateLimitAutoResumeDelay
	}
	return defaultMaxRateLimitAutoResumeAge
}

// CancelledByUser is the default reason recorded on a cancelled scan, and the
// one an operator's Cancel button carries. Exported so the web layer records
// the same text on a queued row it flips itself.
const CancelledByUser = "cancelled by user"

// errorColumn names scans.error in the Updates maps and Select lists below, the
// way internal/web names it errorKey. The column is written from a dozen places
// in this file, and spelling it out once more collides with the KindError event
// kind, which carries the same string for an unrelated reason.
const errorColumn = "error"

// runningScan tracks one in-flight scan: the func that aborts it, plus the
// reason the abort should be recorded under. Without the reason, every
// cancellation reads "cancelled by user" whatever asked for it, so a scan
// stopped by a maintainer's opt-out would be misattributed to the operator.
type runningScan struct {
	cancelMu sync.Mutex
	cancel   context.CancelFunc
	reason   string
}

// CancelWithAudit records a cancellation request before signalling the runner,
// whose row takes reason as its error when it unwinds; an empty reason falls
// back to CancelledByUser and a nil audit skips the record. It returns true when
// a running job was found or false when the scan is queued or already finished,
// in which case the caller should flip the row itself. The callback must not request
// another cancellation of the same scan. A failed audit leaves the runner
// untouched; repeated requests with the same reason do not repeat the audit.
func (w *Worker) CancelWithAudit(scanID uint, reason string, audit func() error) (bool, error) {
	if reason == "" {
		reason = CancelledByUser
	}
	w.mu.Lock()
	rs, ok := w.running[scanID]
	w.mu.Unlock()
	if !ok {
		return false, nil
	}
	// Database I/O must not hold the worker-wide mutex or stall unrelated jobs.
	rs.cancelMu.Lock()
	defer rs.cancelMu.Unlock()
	w.mu.Lock()
	active := w.running[scanID] == rs
	previousReason := rs.reason
	w.mu.Unlock()
	if !active {
		return false, nil
	}
	if audit != nil && previousReason != reason {
		if err := audit(); err != nil {
			return true, err
		}
	}
	w.mu.Lock()
	rs.reason = reason
	w.mu.Unlock()
	rs.cancel()
	return true, nil
}

// cancelReason is the reason the in-flight scan was cancelled under, empty when
// nothing asked for a specific one (a shutdown, or a job that is not running).
func (w *Worker) cancelReason(scanID uint) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if rs, ok := w.running[scanID]; ok {
		return rs.reason
	}
	return ""
}

func (w *Worker) publish(scanID, repoID uint, name, data string) {
	if w.OnEvent != nil {
		w.OnEvent(scanID, repoID, name, data)
	}
}

// apiBaseFor picks the skill API address context.json advertises to a job.
func (w *Worker) apiBaseFor(skillName string) string {
	if r, ok := w.Runner.(HostSplitRunner); ok && r.runsOnHost(skillName) {
		return r.HostAPIBase
	}
	return w.APIBase
}

// workRoot returns the per-scan workspace directory under DataDir.
func (w *Worker) workRoot(scanID uint) string {
	return filepath.Join(w.DataDir, fmt.Sprintf("scan-%d", scanID))
}

// resolveMaxTurns picks a scan's turn cap: the skill's own cap when it sets
// one, else the operator-configured default read live from settings so a
// change on the Settings page applies to the next scan without a restart. A
// 0 result leaves the runner's startup default (the --max-turns flag) as the
// downstream fallback.
func (w *Worker) resolveMaxTurns(skillMaxTurns int) int {
	if skillMaxTurns > 0 {
		return skillMaxTurns
	}
	return db.SettingInt(w.DB, db.SettingDefaultMaxTurns)
}

// workspaceScanID returns the scan id whose workspace path a run should
// use. A fresh scan uses its own id; a retry that resumes a session reuses
// the lineage-root id so claude executes in the same working directory the
// original run did — claude keys its resumable session store by cwd, so a
// different path means --resume can't find the conversation.
func workspaceScanID(scan *db.Scan) uint {
	if scan.ResumedFromScanID != nil && *scan.ResumedFromScanID != 0 {
		return *scan.ResumedFromScanID
	}
	return scan.ID
}

// scanWorkRoot is workRoot resolved through the resume lineage.
func (w *Worker) scanWorkRoot(scan *db.Scan) string {
	return w.workRoot(workspaceScanID(scan))
}

// harnessStateDir is the host directory holding the active harness's
// session store for this scan's lineage. The container runner mounts it
// at /harness-state and points the harness at it via StateEnv, so the
// conversation survives a container exit; it lives outside the per-scan
// workspace (which is deleted when the scan finishes) and is keyed by
// the lineage root so a retry finds the original run's session. The
// local runner ignores it and uses the host's own ~/.claude.
func (w *Worker) harnessStateDir(scan *db.Scan) string {
	return w.harnessStateDirID(workspaceScanID(scan))
}

const (
	harnessStateDirName = "harness-state"
	// legacyHarnessStateDirName is the pre-rename directory name.
	// migrateLegacyState renames it in place at startup so existing
	// resume stores survive the rename. Remove once no deployment can
	// have the old directory (one release after this change ships).
	legacyHarnessStateDirName = "claude-config"
)

func (w *Worker) harnessStateDirID(scanID uint) string {
	return filepath.Join(w.DataDir, harnessStateDirName, fmt.Sprintf("scan-%d", scanID))
}

// RemoveScanArtifacts deletes the on-disk per-scan workspace, harness state
// directory and saved partial report for scanID. Normal terminal cleanup
// removes workspaces, while resumable scans (failed or max-turns-hit) keep
// their state dir and saved report so a retry can resume the session; this
// explicit removal path reclaims all three. It is a no-op when the
// directories are already gone. Passing every scan id of a repository covers
// resume lineages too: a retry reuses its root's workspace id, and the root
// scan is itself in the repo, while the retry's own id maps to a directory
// that was never created.
func (w *Worker) RemoveScanArtifacts(scanID uint) error {
	return errors.Join(
		os.RemoveAll(w.workRoot(scanID)),
		os.RemoveAll(w.harnessStateDirID(scanID)),
		os.RemoveAll(w.resumeReportDirID(scanID)),
	)
}

// chatWorkRoot returns the conversation-stable workspace directory for a chat.
// Unlike scans, chat turns must reuse one directory across turns:
// the harness keys its resumable session store by cwd, so a per-turn path would
// break `--resume`.
func chatWorkRoot(dataDir string, convID uint) string {
	return filepath.Join(dataDir, fmt.Sprintf("chat-%d", convID))
}

// chatHarnessStateDir is the conversation-stable harness state directory the
// container runner mounts at /harness-state so the session store survives a
// container exit between turns.
func chatHarnessStateDir(dataDir string, convID uint) string {
	return filepath.Join(dataDir, harnessStateDirName, fmt.Sprintf("chat-%d", convID))
}

// RemoveChatArtifacts deletes a conversation's on-disk workspace and harness
// state directory. Called when the conversation itself or its owning repository
// is deleted; a no-op when the directories are already gone.
func (w *Worker) RemoveChatArtifacts(convID uint) error {
	return errors.Join(
		os.RemoveAll(chatWorkRoot(w.DataDir, convID)),
		os.RemoveAll(chatHarnessStateDir(w.DataDir, convID)),
	)
}

// applyResume fills a SkillJob's session-resume inputs from the scan: the
// harness session id to continue (set on a retry that carries one forward
// from a failed or max-turns-hit run) and the persistent state dir the
// container runner mounts so the session store survives a container exit.
// A fresh scan has an empty SessionID, so the harness starts a new
// conversation. What the id names depends on the harness (a claude session,
// a codex thread, an opencode session); the runner never interprets it.
func (w *Worker) applyResume(scan *db.Scan, sj *SkillJob, emit func(Event)) {
	sj.StateDir = w.harnessStateDir(scan)
	if scan.SessionID != "" {
		sj.ResumeSessionID = scan.SessionID
		emit(Event{Kind: KindText, Text: "resuming session " + scan.SessionID})
	}
}

// scanEmitter returns the emit callback handed to a job handler and a snapshot
// callback that materializes its buffered log into scan.Log. Event accumulation
// stays linear, live publication remains immediate, and DB persistence is
// batched to logFlushInterval. wrap snapshots before final persistence so a
// scan that finishes between flushes still lands its full log. Session
// events bypass batching: a session id is small, terminal-only changes,
// and must hit the DB the moment it appears so a crash mid-run leaves the
// scan resumable.
func (w *Worker) scanEmitter(scan *db.Scan) (func(Event), func()) {
	interval := w.logFlushInterval()
	lastFlush := w.now()
	// Captured now because the scan token is cleared when the scan finishes.
	credentials := scanCredentials(scan)
	var logBuilder strings.Builder
	logBuilder.Grow(len(scan.Log))
	logBuilder.WriteString(scan.Log)
	snapshot := func() {
		scan.Log = logBuilder.String()
	}
	return func(e Event) {
		if e.Kind == KindSession {
			if e.SessionID != "" && e.SessionID != scan.SessionID {
				scan.SessionID = e.SessionID
				scan.SessionCostUSD = 0
				w.DB.Model(&db.Scan{}).Where("id = ?", scan.ID).Updates(map[string]any{
					"session_id": e.SessionID, "session_cost_usd": 0,
				})
			}
			return
		}
		if e.Kind == KindRateLimit && e.RateLimit != nil {
			w.recordRateLimit(*e.RateLimit)
		}
		if e.Kind == KindResult {
			e = w.recordScanResult(scan, e)
		}
		// Redact before FormatEvent, which cuts tool text to 300 bytes and can
		// leave part of a credential that no longer matches in full. Agent is a
		// subagent's task description, which FormatEvent prints as a prefix.
		e.Text = redactText(e.Text, credentials)
		e.Agent = redactText(e.Agent, credentials)
		line := FormatEvent(e)
		logBuilder.WriteString(line)
		logBuilder.WriteByte('\n')
		if w.now().Sub(lastFlush) >= interval {
			snapshot()
			w.DB.Model(&db.Scan{}).Where("id = ?", scan.ID).Update("log", scan.Log)
			lastFlush = w.now()
		}
		w.publish(scan.ID, scan.RepositoryID, "scan-log", line+"\n")
	}, snapshot
}

func (w *Worker) recordScanResult(scan *db.Scan, e Event) Event {
	if e.SessionCostUSD > 0 {
		e.CostUSD = max(e.SessionCostUSD-scan.SessionCostUSD, 0)
		scan.SessionCostUSD = max(e.SessionCostUSD, scan.SessionCostUSD)
	} else if e.CostUSD == 0 {
		e.CostUSD = CostFromUsage(scan.Model, e.Usage)
	}
	scan.CostUSD += e.CostUSD
	scan.Turns += e.Turns
	scan.InputTokens += e.Usage.InputTokens
	scan.OutputTokens += e.Usage.OutputTokens
	scan.CacheReadTokens += e.Usage.CacheReadTokens
	scan.CacheWriteTokens += e.Usage.CacheWriteTokens
	if e.SessionCostUSD > 0 {
		// Save the total and its charged increment together before a crash can resume it.
		if err := w.DB.Model(&db.Scan{}).Where("id = ?", scan.ID).Updates(map[string]any{
			"cost_usd": scan.CostUSD, "session_cost_usd": scan.SessionCostUSD,
			"turns": scan.Turns, "input_tokens": scan.InputTokens,
			"output_tokens": scan.OutputTokens, "cache_read_tokens": scan.CacheReadTokens,
			"cache_write_tokens": scan.CacheWriteTokens,
		}).Error; err != nil {
			w.Log.Warn("save scan cost", "scan", scan.ID, "err", err)
		}
	}
	return e
}

// clearSessionStore wipes a finished scan's resume state so its next
// deliberate re-run starts fresh: it drops the session id and tears down the
// persisted claude session store. Only called on ordinary "done" — failed and
// max-turns-hit scans keep both so a UI retry can --resume instead of
// restarting from turn 0.
func (w *Worker) clearSessionStore(scan *db.Scan) {
	scan.SessionID = ""
	if rmErr := os.RemoveAll(w.harnessStateDir(scan)); rmErr != nil {
		w.Log.Warn("session store cleanup failed", "scan", scan.ID, "err", rmErr)
	}
	w.removeResumeReport(scan)
}

func (w *Worker) Register(q *queue.Queue) {
	w.Queue = q
	w.migrateLegacyState()
	if removed, err := w.sweepOrphanScanArtifacts(); err != nil {
		w.Log.Warn("orphan scan artifact sweep failed", "removed", removed, "err", err)
	} else if removed > 0 {
		w.Log.Info("removed orphan scan artifacts", "count", removed)
	}
	q.Register(JobSkill, w.wrap(w.doSkill))
	q.Register(JobExposure, w.wrap(w.doExposure))
	w.scheduleNextAccountResume()
}

// migrateLegacyState brings pre-rename on-disk and in-row state forward
// so a deployment upgraded across the harness-naming rename keeps its
// resume stores and its account-paused scans keep auto-resuming without
// every LIKE query having to match two prefixes. Both steps are no-ops
// on a fresh install.
func (w *Worker) migrateLegacyState() {
	// {data}/claude-config -> {data}/harness-state, so existing session
	// stores survive the harnessStateDir rename. Only when the old
	// directory exists and the new one does not; anything else is left
	// alone so a partially-migrated tree is never clobbered.
	if w.DataDir != "" {
		oldDir := filepath.Join(w.DataDir, legacyHarnessStateDirName)
		newDir := filepath.Join(w.DataDir, harnessStateDirName)
		if _, err := os.Stat(oldDir); err == nil {
			if _, err := os.Stat(newDir); errors.Is(err, os.ErrNotExist) {
				if err := os.Rename(oldDir, newDir); err != nil {
					w.Log.Warn("migrate harness state dir", "from", oldDir, "to", newDir, "err", err)
				}
			}
		}
	}
	// Rewrite the pre-rename AccountPausePrefix in scans.error so the
	// single-pattern LIKE queries (worker.go, web/scans.go) still find
	// scans that were account-paused before the upgrade. Scoped to
	// paused rows only, which is a small transient set.
	if w.DB != nil {
		res := w.DB.Exec(
			"UPDATE scans SET error = REPLACE(error, ?, ?) WHERE status = ? AND error LIKE ?",
			legacyAccountPausePrefix, AccountPausePrefix, db.ScanPaused, legacyAccountPausePrefix+"%",
		)
		if res.Error != nil {
			w.Log.Warn("migrate account-pause prefix", "err", res.Error)
		} else if res.RowsAffected > 0 {
			w.Log.Info("migrated account-pause prefix on paused scans", "rows", res.RowsAffected)
		}
	}
}

// handler does the actual work for one job kind. It receives the loaded scan
// (with Repository preloaded) and an emit callback that appends to Scan.Log.
// The returned report string lands in Scan.Report.
type handler func(ctx context.Context, scan *db.Scan, emit func(Event)) (report string, err error)

// loadQueuedScan returns nil for stale queue messages: either the scan was
// deleted or it has already left the queued state. Database failures remain
// errors so goqite can retry them.
func (w *Worker) loadQueuedScan(scanID uint) (*db.Scan, error) {
	var scan db.Scan
	err := w.DB.Preload("Repository").First(&scan, scanID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		w.Log.Info("dropping stale job: scan deleted", "scan", scanID)
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load scan %d: %w", scanID, err)
	}
	if scan.Status != db.ScanQueued {
		w.Log.Info("dropping stale job", "scan", scan.ID, "status", scan.Status)
		return nil, nil
	}
	if scan.SessionID != "" && scan.SessionCostUSD == 0 && scan.ParentScanID != nil {
		var parent db.Scan
		err := w.DB.Select("session_cost_usd").
			Where("id = ? AND session_id = ?", *scan.ParentScanID, scan.SessionID).Find(&parent).Error
		if err != nil {
			return nil, fmt.Errorf("load parent session cost for scan %d: %w", scan.ID, err)
		}
		scan.SessionCostUSD = parent.SessionCostUSD
	}
	return &scan, nil
}

// wrap turns a handler into a goqite jobs.Func: decode payload, load the
// scan row, run the handler, persist status/log/report. Errors from the
// handler mark the scan failed but return nil to goqite so it does not
// auto-retry expensive work; the user re-queues from the UI.
func (w *Worker) wrap(h handler) func(context.Context, []byte) error {
	return func(ctx context.Context, body []byte) error {
		var p queue.Payload
		if err := json.Unmarshal(body, &p); err != nil {
			return fmt.Errorf("decode payload: %w", err)
		}
		scan, err := w.loadQueuedScan(p.ScanID)
		if err != nil || scan == nil {
			return err
		}
		release, proceed, err := w.admitScan(ctx, scan, p.Attempt)
		if !proceed {
			return err
		}
		saved := true
		defer func() { release(saved) }()

		timeout := w.ScanTimeout
		if timeout <= 0 {
			timeout = DefaultScanTimeout
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ctx = withScanBudget(ctx, scanBudget{MemoryMiB: w.ScanMemoryMiB, DiskMiB: w.ScanDiskMiB})
		w.mu.Lock()
		if w.running == nil {
			w.running = make(map[uint]*runningScan)
		}
		w.running[scan.ID] = &runningScan{cancel: cancel}
		w.mu.Unlock()
		defer func() {
			w.mu.Lock()
			delete(w.running, scan.ID)
			w.mu.Unlock()
		}()

		if err := w.startScanUnlessOverage(scan); err != nil {
			return w.dropUnclaimedScan(scan, err)
		}
		// The claim is the only moment a row leaves `queued`, and finalizeScan
		// is minutes away: without this the list pages keep showing the scan as
		// queued for its whole run.
		w.publish(scan.ID, scan.RepositoryID, "scan-status", string(scan.Status))

		if w.RefreshEcosystemsCache != nil && !scan.Repository.IsLocal() && !scan.IsCandidate() {
			if err := w.RefreshEcosystemsCache(ctx, scan.RepositoryID); err != nil {
				w.Log.Warn("ecosystems refresh failed", "scan", scan.ID, "repo", scan.RepositoryID, "err", err)
			}
		}

		emit, snapshotLog := w.scanEmitter(scan)

		var report string
		err = ctx.Err()
		if err == nil {
			report, err = h(ctx, scan, emit)
		}
		err = w.finalizeScan(ctx, scan, report, err, timeout, emit, snapshotLog)
		saved = err == nil
		return err
	}
}

// admitScan takes the group hold then runs the checks a queued scan passes before its claim.
func (w *Worker) admitScan(ctx context.Context, scan *db.Scan, attempt int) (release func(saved bool), proceed bool, err error) {
	if scan.Repository.FederationOptedOut() {
		return nil, false, w.cancelOptedOut(scan)
	}
	if scan.IsCandidate() {
		if exp, ok := w.CandidateExperiments[scan.CandidateExperiment]; !ok || exp.ConfigSHA256 != scan.CandidateConfigSHA256 {
			return nil, false, w.cancelQueuedScan(scan, CandidateConfigCancelReason)
		}
	}
	release, err = w.holdGroupSpend(scan)
	if capped, ok := errors.AsType[*groupCapError](err); ok {
		return nil, false, w.skipGroupCapped(scan, capped)
	}
	if err != nil {
		return nil, false, w.deferUnreadGroupBudget(ctx, scan, attempt, err)
	}
	if scan.Kind == JobSkill {
		deferred, err := w.preflightSkillUnlessOverage(ctx, scan, attempt)
		if err != nil || deferred {
			release(true)
			return nil, false, err
		}
	}
	// A sibling may have spent the rest of the budget during preflight.
	if capped := w.heldGroupCapped(scan); capped != nil {
		release(true)
		return nil, false, w.skipGroupCapped(scan, capped)
	}
	return release, true, nil
}

// OptOutCancelReason is the error text left on a scan stopped because the
// repository's maintainer asked federated instances not to scan it. Shared
// with the web layer so the reason reads the same whether the sweep on the
// opt-out itself or this gate flipped the row.
const OptOutCancelReason = "cancelled: maintainer opted out of federated scanning"

// CandidateConfigCancelReason is the error text left on a queued candidate
// whose experiment was removed from the config or changed since enqueue.
const CandidateConfigCancelReason = "cancelled: candidate experiment removed or changed"

// cancelOptedOut drops a job whose repository opted out between enqueue and
// dispatch. The enqueue gate refuses new scans, but a row already on the
// queue still reaches the worker, and running it is exactly what the opt-out
// forbids; the web sweep cannot close that window on its own because a scan
// can be claimed from the queue while it runs.
func (w *Worker) cancelOptedOut(scan *db.Scan) error {
	return w.cancelQueuedScan(scan, OptOutCancelReason)
}

// cancelQueuedScan drops a job the dispatch gate refused, leaving reason on
// the row. A failed write is returned so goqite redelivers the job instead of
// acknowledging it and stranding the row in `queued`.
func (w *Worker) cancelQueuedScan(scan *db.Scan, reason string) error {
	now := time.Now()
	scan.Status = db.ScanCancelled
	scan.StatusPriority = db.StatusPriorityFor(db.ScanCancelled)
	scan.Error = reason
	scan.FinishedAt = &now
	scan.APIToken = ""
	// A pause and repository deletion may have won since dispatch loaded
	// this row. Only transition an existing queued scan; Save would upsert it.
	res := w.DB.Model(&db.Scan{}).Where("id = ? AND status = ?", scan.ID, db.ScanQueued).
		Updates(map[string]any{
			"status": scan.Status, "status_priority": scan.StatusPriority,
			errorColumn: scan.Error, "finished_at": scan.FinishedAt, "api_token": "",
		})
	if res.Error != nil {
		return fmt.Errorf("cancel queued scan %d: %w", scan.ID, res.Error)
	}
	if res.RowsAffected == 0 {
		return nil
	}
	w.publish(scan.ID, scan.RepositoryID, "scan-status", string(scan.Status))
	w.Log.Warn("dropping job", "scan", scan.ID, "repo", scan.RepositoryID, "reason", reason)
	return nil
}

// errScanClaimLost means the row left `queued` between the dispatch gate
// reading it and this worker claiming it, so whoever moved it already owns its
// fate. errRepoOptedOut means the maintainer opted out in that same window.
// Neither is a job failure: wrap drops the job.
var (
	errScanClaimLost = errors.New("scan is no longer queued")
	errRepoOptedOut  = errors.New("repository opted out of federated scanning")
)

// dropUnclaimedScan turns a claim startScan refused into the job's outcome: nil
// when the row was taken out from under this pickup, so goqite drops the job
// instead of retrying expensive work, and err itself for a real failure. An
// opt-out gets its terminal row written here, since the rolled-back claim left
// the scan queued with nothing else about to run it.
func (w *Worker) dropUnclaimedScan(scan *db.Scan, err error) error {
	switch {
	case errors.Is(err, errRepoOptedOut):
		return w.cancelOptedOut(scan)
	case errors.Is(err, errScanClaimLost):
		w.Log.Info("dropping job: scan left the queue during pickup", "scan", scan.ID)
		return nil
	}
	return err
}

// startScan claims a queued scan for this worker and records its audit event in
// one transaction, so a scan never appears to have started without a
// corresponding timeline entry.
//
// The claim is conditional rather than a blind Save, because nothing serialises
// the dispatch gate above against the opt-out sweep: a Save would write every
// column and resurrect as running a row the sweep had just cancelled. The
// opt-out re-read comes after the UPDATE on purpose: the row is write-locked
// from there until commit, so an opt-out either landed before it, and is seen
// here in time to roll the claim back, or lands after and finds a running row
// for its own sweep to stop. Reading first would leave a gap between the read
// and the write for exactly the interleaving this closes.
func (w *Worker) startScan(scan *db.Scan) error {
	now := time.Now()
	backend := scan.Backend
	if br, ok := w.Runner.(BackendReporter); ok {
		backend = br.Backend()
	}
	return db.TimedTransaction(w.DB, w.scanTransactionLog(scan, "start_scan"), func(tx *gorm.DB) error {
		res := tx.Model(&db.Scan{}).Where("id = ? AND status = ?", scan.ID, db.ScanQueued).
			Updates(map[string]any{
				"status":          db.ScanRunning,
				"status_priority": db.StatusPriorityFor(db.ScanRunning),
				"started_at":      &now,
				"log":             "",
				errorColumn:       "",
				"backend":         backend,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return errScanClaimLost
		}
		var repo db.Repository
		if err := tx.Select("id, federation_opt_out_at, threat_model, scan_config").First(&repo, scan.RepositoryID).Error; err != nil {
			return err
		}
		if repo.FederationOptedOut() {
			return errRepoOptedOut
		}
		// Snapshot the inputs this run was handed, including digests of the
		// repository threat model and scan config as they stand inside this
		// transaction. Guarded on emptiness in SQL rather than on the
		// in-memory value: the claim above can run more than once per row,
		// because resuming a paused scan puts it back to `queued` instead of
		// creating a new one, and rewriting the recipe then would replace the
		// state at first pickup with the state at the latest resume — losing
		// exactly the provenance the column exists to keep. `backend` is a
		// standing example: it is re-resolved on every claim, so a scan
		// paused before a -backend switch and resumed after would have its
		// recipe silently restamped with the new one.
		recipe, err := buildScanRecipe(scan, backend, repo.ThreatModel, repo.ScanConfig,
			w.CandidateExperiments[scan.CandidateExperiment].PromptSHA256)
		if err != nil {
			return err
		}
		sealed := tx.Model(&db.Scan{}).
			Where("id = ? AND (recipe IS NULL OR recipe = '')", scan.ID).
			Update("recipe", recipe)
		if sealed.Error != nil {
			return sealed.Error
		}
		if sealed.RowsAffected > 0 {
			scan.Recipe = recipe
		}
		scan.Status = db.ScanRunning
		scan.StatusPriority = db.StatusPriorityFor(db.ScanRunning)
		scan.StartedAt = &now
		scan.Log = ""
		scan.Error = ""
		scan.Backend = backend
		return db.LogScanEvent(tx, db.AuditEventScanStarted, scan)
	})
}

// finalizeScan persists the terminal/paused scan state, fires
// post-completion hooks, bulk-pauses the rest of the queue when this scan
// hit an account-level Claude problem, cleans up the workspace, and publishes
// the status. It returns an error only when the terminal save fails, which
// wrap propagates to goqite.
func (w *Worker) finalizeScan(ctx context.Context, scan *db.Scan, report string, err error, timeout time.Duration, emit func(Event), snapshotLog func()) error {
	// Read before wrap's deferred cleanup drops the entry, so a cancellation
	// that named a reason keeps it instead of falling back to the operator's.
	finishScan(ctx, scan, report, err, timeout, w.cancelReason(scan.ID), emit)
	if scan.Status == db.ScanPaused && scan.Error == OveragePauseReason {
		w.overageMu.Lock()
		defer w.overageMu.Unlock()
		_, reset := w.overageState()
		scan.PausedUntil = reset
		scan.Error = appendAutoResume(OveragePauseReason, reset)
		w.scheduleAccountResumeAtValue(reset)
	}
	// Before the workspace is deleted below. It also runs before the log
	// snapshot so the scan log says what was kept.
	w.saveResumeReport(scan, emit)
	snapshotLog()
	if scan.Status == db.ScanDone && !scan.MaxTurnsHit && !scan.CostCapped {
		w.clearSessionStore(scan)
	}
	scan.StatusPriority = db.StatusPriorityFor(scan.Status)
	if scan.Status.Terminal() {
		scan.APIToken = ""
	}
	if eventKind, ok := db.ScanLifecycleEventKind(scan.Status); ok {
		if saveErr := db.TimedTransaction(w.DB, w.scanTransactionLog(scan, "finalize_scan"), func(tx *gorm.DB) error {
			if err := tx.Save(scan).Error; err != nil {
				return err
			}
			return db.LogScanEvent(tx, eventKind, scan)
		}); saveErr != nil {
			return saveErr
		}
	} else if saveErr := w.DB.Save(scan).Error; saveErr != nil {
		return saveErr
	}
	if !w.maybeFireScanFinalized(scan, err) {
		w.maybeFireScanGroupSettled(scan)
	}
	w.maybeFireScanFailed(scan)
	if accErr, isAccountErr := errors.AsType[*AccountError](err); isAccountErr && scan.Status == db.ScanPaused {
		w.pauseQueuedOnAccountError(scan.ID)
		if rawReset := w.resolveAccountReset(accErr, emit); rawReset != nil {
			effective, applyErr := w.applyAccountPauseReset(scan.ID, scan.Error, rawReset)
			if applyErr != nil {
				w.Log.Warn("account-pause reset update failed", "scan", scan.ID, "err", applyErr)
			} else if effective != nil {
				scan.PausedUntil = effective
				scan.Error = appendAutoResume(scan.Error, effective)
				w.scheduleAccountResumeAt(*effective)
			}
		}
		// resolveAccountReset emitted after the Save above; persist that log tail.
		snapshotLog()
		if logErr := w.DB.Model(&db.Scan{}).Where("id = ?", scan.ID).Update("log", scan.Log).Error; logErr != nil {
			w.Log.Warn("account-pause log update failed", "scan", scan.ID, "err", logErr)
		}
	}
	// The clone cache may have grown (clone/fetch/unshallow); refresh the
	// cached size so the repo list reads it from the row instead of walking
	// the filesystem per render (#126).
	if !scan.Repository.IsLocal() {
		w.refreshRepoDiskUsage(scan.RepositoryID, scan.IsCandidate())
	}
	if scan.Status.Terminal() {
		if rmErr := os.RemoveAll(w.scanWorkRoot(scan)); rmErr != nil {
			w.Log.Warn("workspace cleanup failed", "scan", scan.ID, "err", rmErr)
		}
	}
	w.publish(scan.ID, scan.RepositoryID, "scan-status", string(scan.Status))
	w.Log.Info("job finished", "scan", scan.ID, "kind", scan.Kind, "status", scan.Status)
	return nil
}

// resolveAccountReset accepts only fresh, plausible reset times; nil leaves the
// batch paused for manual resume.
func (w *Worker) resolveAccountReset(accErr *AccountError, emit func(Event)) *time.Time {
	if accErr == nil || accErr.ResetAt == nil {
		emit(Event{Kind: KindText, Text: "no rate-limit reset reported; leaving paused for manual resume"})
		return nil
	}
	now := w.now().UTC()
	resetAt := accErr.ResetAt.UTC()
	if !resetAt.After(now) {
		emit(Event{Kind: KindText, Text: "rate-limit reset time is already in the past"})
		return nil
	}
	if wait := resetAt.Sub(now); wait > w.maxRateLimitAutoResumeDelay() {
		emit(Event{Kind: KindText, Text: fmt.Sprintf("rate-limit reset time %s is beyond auto-resume limit %s", resetAt.UTC().Format(time.RFC3339), w.maxRateLimitAutoResumeDelay())})
		return nil
	}
	emit(Event{Kind: KindText, Text: "rate limit reset detected; auto-resume after " + resetAt.UTC().Format(time.RFC3339)})
	return &resetAt
}

// maybeFireScanFinalized invokes the OnScanFinalized hook once a scan has
// finished its analysis with findings committed, and reports whether the scan
// reached that state. A fail_on threshold leaves Status=ScanFailed but the
// findings are already persisted (see finishErroredScan), so a deep-dive that
// trips fail_on must still trigger downstream dedup — exactly the
// high-severity case we most want deduped.
//
// The return value is about the scan, not about the hook: it says the scan
// finalized, whether or not a hook was installed to hear it. That keeps
// maybeFireScanGroupSettled the exact complement of this call.
func (w *Worker) maybeFireScanFinalized(scan *db.Scan, runErr error) bool {
	_, failOnThreshold := errors.AsType[*FailOnThresholdError](runErr)
	if scan.Status != db.ScanDone && !failOnThreshold {
		return false
	}
	if w.OnScanFinalized != nil && !scan.IsCandidate() {
		w.OnScanFinalized(scan)
	}
	return true
}

// maybeFireScanGroupSettled invokes the OnScanGroupSettled hook for a batched
// scan that reached a terminal state the finalized hook does not cover: a
// timeout, a cancel or a runner error. A consumer waiting for the cohort to
// drain has to hear these. Without it, the batch whose last sibling fails
// leaves every earlier sibling already suppressed on its account and nothing
// left to re-trigger the work — the cohort silently gets no pass at all.
func (w *Worker) maybeFireScanGroupSettled(scan *db.Scan) {
	if w.OnScanGroupSettled == nil || scan.ScanGroup == "" || !scan.Status.Terminal() || scan.IsCandidate() {
		return
	}
	w.OnScanGroupSettled(scan)
}

// SettleScanGroup reports a scan that reached a terminal state without
// passing through finalizeScan, so the cohort hook still fires. Cancellation
// from the web layer flips a queued row in place (scanCancel, scansCancelAll,
// federation opt-out) — the worker never sees it, so a batch whose last
// outstanding sibling is cancelled that way would leave every earlier sibling
// already suppressed and nothing left to trigger the pass.
//
// The hook's own preconditions still apply, so a caller may hand over any
// terminal scan without checking whether it was grouped.
func (w *Worker) SettleScanGroup(scan *db.Scan) {
	w.maybeFireScanGroupSettled(scan)
}

func (w *Worker) maybeFireScanFailed(scan *db.Scan) {
	if w.OnScanFailed != nil && scan.Status == db.ScanFailed && !scan.IsCandidate() {
		w.OnScanFailed(scan)
	}
}

func finishScan(ctx context.Context, scan *db.Scan, report string, err error, timeout time.Duration, cancelReason string, emit func(Event)) {
	scan.FinishedAt = new(time.Now())
	scan.MaxTurnsHit = false
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		scan.Status = db.ScanFailed
		scan.Error = fmt.Sprintf("scan timed out after %s", timeout)
		emit(Event{Kind: KindError, Text: scan.Error})
	case errors.Is(ctx.Err(), context.Canceled):
		scan.Status = db.ScanCancelled
		if cancelReason == OveragePauseReason {
			scan.Status = db.ScanPaused
			scan.Report = report
		}
		scan.Error = cmp.Or(cancelReason, CancelledByUser)
		emit(Event{Kind: KindError, Text: scan.Error})
	case err != nil:
		finishErroredScan(scan, report, err, emit)
	default:
		scan.Status = db.ScanDone
		scan.Report = report
	}
}

func finishErroredScan(scan *db.Scan, report string, err error, emit func(Event)) {
	scan.Status = db.ScanFailed
	scan.Error = redactText(err.Error(), scanCredentials(scan))
	_, maxTurns := errors.AsType[*MaxTurnsReachedError](err)
	_, failOnThreshold := errors.AsType[*FailOnThresholdError](err)
	_, schemaValidation := errors.AsType[*SchemaValidationError](err)
	_, accountErr := errors.AsType[*AccountError](err)
	switch {
	case maxTurns:
		scan.Status = db.ScanDone
		scan.Report = report
		scan.Error = ""
		scan.MaxTurnsHit = true
		emit(Event{Kind: KindText, Text: "scan completed (hit max turns cap)"})
	case failOnThreshold:
		scan.Report = report
		emit(Event{Kind: KindError, Text: scan.Error})
	case schemaValidation:
		scan.Report = report
	case accountErr:
		// Account-level Claude failures pause the batch instead of failing scans
		// one by one.
		scan.Status = db.ScanPaused
		emit(Event{Kind: KindError, Text: scan.Error})
	default:
		emit(Event{Kind: KindError, Text: scan.Error})
	}
}

// accountPauseReasonBase shares AccountPausePrefix with trigger rows so
// the scans page can group the batch together.
const accountPauseReasonBase = AccountPausePrefix + " Queued scan paused automatically"

func accountPauseReason(resetAt *time.Time) string {
	if resetAt == nil || resetAt.IsZero() {
		return accountPauseReasonBase + "; resume once the account recovers."
	}
	return appendAutoResume(accountPauseReasonBase+" until the provider rate limit resets.", resetAt)
}

func appendAutoResume(msg string, resetAt *time.Time) string {
	if resetAt == nil || resetAt.IsZero() {
		return msg
	}
	return msg + autoResumeAfterPrefix + resetAt.UTC().Format(time.RFC3339) + "."
}

// replaceAutoResume swaps the reset suffix without clobbering the row's detail.
func replaceAutoResume(msg string, resetAt *time.Time) string {
	return appendAutoResume(stripAutoResume(msg), resetAt)
}

// stripAutoResume removes existing auto-resume metadata before rewriting it.
func stripAutoResume(msg string) string {
	if i := strings.Index(msg, autoResumeAfterPrefix); i >= 0 {
		return strings.TrimRight(msg[:i], " ")
	}
	if i := strings.Index(msg, autoResumeFailurePrefix); i >= 0 {
		return strings.TrimRight(msg[:i], " ")
	}
	return msg
}

const (
	autoResumeAfterPrefix   = " Auto-resume after "
	autoResumeFailurePrefix = " Auto-resume failed: "
	maxAutoResumeErrorBytes = 600
)

func appendAutoResumeFailure(msg string, err error) string {
	if msg == "" {
		msg = accountPauseReason(nil)
	}
	msg = stripAutoResume(msg)
	detail := err.Error()
	if len(detail) > maxAutoResumeErrorBytes {
		detail = detail[:maxAutoResumeErrorBytes] + "..."
	}
	return msg + autoResumeFailurePrefix + detail
}

// pauseQueuedOnAccountError pauses every queued scan behind an account-level
// Claude failure; queued jobs later drop themselves when wrap sees the DB state.
func (w *Worker) pauseQueuedOnAccountError(triggerID uint) {
	now := w.now().UTC()
	reason := accountPauseReason(nil)
	var paused int
	err := w.DB.Transaction(func(tx *gorm.DB) error {
		var queued []db.Scan
		if err := tx.Omit("log", "report").Where("status = ?", db.ScanQueued).Find(&queued).Error; err != nil {
			return err
		}
		for _, scan := range queued {
			res := tx.Model(&db.Scan{}).Where("id = ? AND status = ?", scan.ID, db.ScanQueued).Updates(map[string]any{
				"status":          db.ScanPaused,
				"status_priority": db.StatusPriorityFor(db.ScanPaused),
				errorColumn:       reason,
				"finished_at":     &now,
			})
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				continue
			}
			scan.Status, scan.Error, scan.FinishedAt = db.ScanPaused, reason, &now
			if err := db.LogScanEvent(tx, db.AuditEventScanPaused, &scan); err != nil {
				return err
			}
			paused++
		}
		return nil
	})
	if err != nil {
		w.Log.Warn("pause-on-account-error failed", "trigger", triggerID, "err", err)
		return
	}
	if paused > 0 {
		w.Log.Info("paused queued scans after Claude account error", "count", paused, "trigger", triggerID)
	}
}

// applyAccountPauseReset moves the trigger and batch to the furthest known
// reset, returning that effective reset for scheduling.
func (w *Worker) applyAccountPauseReset(triggerID uint, baseError string, resetAt *time.Time) (*time.Time, error) {
	if resetAt == nil {
		return nil, nil
	}
	resetAtUTC := resetAt.UTC()
	resetAt = &resetAtUTC
	// A concurrent scan may already have found a later binding reset. Ignore any
	// row already beyond the auto-resume window, so a stale or manually-set
	// far-future pause cannot drag every subsequent batch out to it.
	maxAcceptable := w.now().UTC().Add(w.maxRateLimitAutoResumeDelay())
	var latest db.Scan
	if err := w.DB.Select("paused_until").
		Where("id != ? AND status = ? AND error LIKE ? AND paused_until IS NOT NULL AND paused_until <= ?",
			triggerID, db.ScanPaused, AccountPausePrefix+"%", maxAcceptable).
		Order("paused_until DESC").Limit(1).Find(&latest).Error; err != nil {
		return nil, err
	}
	effective := resetAt
	if latest.PausedUntil != nil && latest.PausedUntil.After(*resetAt) {
		effective = latest.PausedUntil
	}

	// Update the triggering scan's reset, keeping its Claude detail. Forward-only
	// so a concurrent finalizer that already pushed this row to a later reset is
	// not pulled back; if the guard skips it, re-read so the returned effective
	// reset reflects the row's actual (possibly later) value.
	trigRes := w.DB.Model(&db.Scan{}).
		Where("id = ? AND status = ? AND (paused_until IS NULL OR paused_until < ?)", triggerID, db.ScanPaused, effective).
		Updates(map[string]any{
			errorColumn:    appendAutoResume(baseError, effective),
			"paused_until": effective,
		})
	if trigRes.Error != nil {
		return nil, trigRes.Error
	}
	if trigRes.RowsAffected == 0 {
		// The guard skipped the row: it was either extended to a later reset by a
		// concurrent finalizer, or is no longer account-paused (manually resumed).
		// Only adopt a later reset while the row is still account-paused; a
		// resumed/absent row matches nothing here, so we never revive a stale one.
		var cur db.Scan
		if err := w.DB.Select("paused_until").
			Where("id = ? AND status = ? AND error LIKE ? AND paused_until IS NOT NULL",
				triggerID, db.ScanPaused, AccountPausePrefix+"%").
			Find(&cur).Error; err != nil {
			return nil, err
		}
		if cur.PausedUntil != nil && cur.PausedUntil.After(*effective) {
			effective = cur.PausedUntil
		}
	}
	// Shared queued rows carry the same message, so extend them in bulk.
	if err := w.DB.Model(&db.Scan{}).
		Where("id != ? AND status = ? AND error LIKE ? AND (paused_until IS NULL OR paused_until < ?)",
			triggerID, db.ScanPaused, accountPauseReasonBase+"%", effective).
		Updates(map[string]any{
			errorColumn:    accountPauseReason(effective),
			"paused_until": effective,
		}).Error; err != nil {
		return nil, err
	}
	// Trigger rows carry Claude detail, so rewrite them individually. The
	// update re-checks the guard to avoid clobbering concurrent changes.
	var triggers []db.Scan
	if err := w.DB.Select("id", errorColumn).
		Where("id != ? AND status = ? AND error LIKE ? AND error NOT LIKE ? AND (paused_until IS NULL OR paused_until < ?)",
			triggerID, db.ScanPaused, AccountPausePrefix+"%", accountPauseReasonBase+"%", effective).
		Find(&triggers).Error; err != nil {
		return nil, err
	}
	for _, tr := range triggers {
		res := w.DB.Model(&db.Scan{}).
			Where("id = ? AND status = ? AND error LIKE ? AND error NOT LIKE ? AND (paused_until IS NULL OR paused_until < ?)",
				tr.ID, db.ScanPaused, AccountPausePrefix+"%", accountPauseReasonBase+"%", effective).
			Updates(map[string]any{
				errorColumn:    replaceAutoResume(tr.Error, effective),
				"paused_until": effective,
			})
		if res.Error != nil {
			return nil, res.Error
		}
	}
	return effective, nil
}

func (w *Worker) scheduleAccountResumeAt(resetAt time.Time) {
	if resetAt.IsZero() || w.DB == nil || w.Queue == nil {
		return
	}
	when := resetAt.Add(w.autoResumeBuffer())
	w.scheduleAutoResumeAt(when)
}

func (w *Worker) scheduleAccountResumeAfter(delay time.Duration) {
	if w.DB == nil || w.Queue == nil {
		return
	}
	if delay < w.autoResumeRetryDelay() {
		delay = w.autoResumeRetryDelay()
	}
	w.scheduleAutoResumeAt(w.now().UTC().Add(delay))
}

func (w *Worker) scheduleAutoResumeAt(when time.Time) {
	delay := when.Sub(w.now().UTC())
	if delay < 0 {
		delay = 0
	}

	w.autoResumeMu.Lock()
	defer w.autoResumeMu.Unlock()
	if w.autoResumeTimer != nil && !when.Before(w.autoResumeAt) {
		return
	}
	if w.autoResumeTimer != nil {
		w.autoResumeTimer.Stop()
	}
	w.autoResumeAt = when
	w.autoResumeTimer = time.AfterFunc(delay, func() {
		resumed, err := w.resumeAccountPaused(context.Background())
		w.autoResumeMu.Lock()
		w.autoResumeTimer = nil
		w.autoResumeAt = time.Time{}
		w.autoResumeMu.Unlock()
		if err != nil {
			w.Log.Warn("auto-resume account-paused scans failed", "err", err)
			w.scheduleAccountResumeAfter(w.autoResumeRetryDelay())
			return
		} else if resumed > 0 {
			w.Log.Info("auto-resumed account-paused scans", "count", resumed)
		}
		w.scheduleNextAccountResume()
	})
}

func (w *Worker) scheduleNextAccountResume() {
	if w.DB == nil || w.Queue == nil {
		return
	}
	w.overageMu.Lock()
	defer w.overageMu.Unlock()
	var scans []db.Scan
	err := w.DB.Select(errorColumn, "paused_until").
		Where("status = ? AND (error LIKE ? OR error LIKE ?)", db.ScanPaused, AccountPausePrefix+"%", OveragePauseReason+"%").
		Order("paused_until ASC").
		Find(&scans).Error
	if err != nil {
		if w.PauseOnOverage {
			w.setPersistedOverageHold(true, nil)
			w.logOverageError(err)
		}
		w.scheduleAccountResumeAfter(w.autoResumeRetryDelay())
		return
	}
	var resets []*time.Time
	var earliest *time.Time
	for _, scan := range scans {
		if strings.HasPrefix(scan.Error, OveragePauseReason) {
			resets = append(resets, scan.PausedUntil)
		}
		if scan.PausedUntil != nil && (earliest == nil || scan.PausedUntil.Before(*earliest)) {
			earliest = scan.PausedUntil
		}
	}
	active, reset := w.overageResetState(resets)
	w.setPersistedOverageHold(active, reset)
	w.scheduleAccountResumeAtValue(earliest)
}

func (w *Worker) resumeAccountPaused(ctx context.Context) (int, error) {
	if w.PauseOnOverage {
		w.overageMu.Lock()
		defer w.overageMu.Unlock()
	}
	if w.Queue == nil {
		return 0, errors.New("queue not configured")
	}
	var scans []db.Scan
	if err := w.DB.Omit("log", "report").
		Where("status = ? AND (error LIKE ? OR error LIKE ?) AND paused_until IS NOT NULL AND paused_until <= ?",
			db.ScanPaused, AccountPausePrefix+"%", OveragePauseReason+"%", w.now().UTC()).
		Order("id").
		Find(&scans).Error; err != nil {
		return 0, err
	}
	var resumed int
	for _, sc := range scans {
		var claimed bool
		if err := w.DB.Transaction(func(tx *gorm.DB) error {
			res := tx.Model(&db.Scan{}).Where("id = ? AND status = ?", sc.ID, db.ScanPaused).Updates(map[string]any{
				"status":          db.ScanQueued,
				"status_priority": db.StatusPriorityFor(db.ScanQueued),
				errorColumn:       "",
				"finished_at":     nil,
				"paused_until":    nil,
			})
			if res.Error != nil || res.RowsAffected == 0 {
				return res.Error
			}
			claimed = true
			resumedScan := sc
			resumedScan.Status, resumedScan.Error, resumedScan.FinishedAt, resumedScan.PausedUntil = db.ScanQueued, "", nil, nil
			return db.LogScanEvent(tx, db.AuditEventScanResumeRequested, &resumedScan)
		}); err != nil {
			return resumed, err
		}
		if !claimed {
			continue
		}
		priority := PrioScan
		if sc.FindingID != nil {
			priority = PrioFinding
		}
		if err := w.Queue.Enqueue(ctx, sc.Kind, sc.ID, priority); err != nil {
			now := w.now().UTC()
			restored := sc
			restored.Error, restored.FinishedAt = appendAutoResumeFailure(sc.Error, err), &now
			restoreErr := w.DB.Transaction(func(tx *gorm.DB) error {
				if err := tx.Model(&db.Scan{}).Where("id = ?", sc.ID).Updates(map[string]any{
					"status":          db.ScanPaused,
					"status_priority": db.StatusPriorityFor(db.ScanPaused),
					errorColumn:       restored.Error,
					"finished_at":     &now,
					"paused_until":    sc.PausedUntil,
				}).Error; err != nil {
					return err
				}
				return db.LogScanEvent(tx, db.AuditEventScanResumeEnqueueFailed, &restored)
			})
			return resumed, errors.Join(err, restoreErr)
		}
		resumed++
	}
	return resumed, nil
}
