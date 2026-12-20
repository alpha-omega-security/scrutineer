package web

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/git-pkgs/cwe"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"scrutineer/internal/akrites"
	"scrutineer/internal/db"
	"scrutineer/internal/queue"
	"scrutineer/internal/repoconfig"
	"scrutineer/internal/vince"
	"scrutineer/internal/worker"
)

// ErrSkillRequiresRemote is returned by enqueueSkillWith when the caller
// asks to run a `requires_remote` skill against a local-directory repo.
// The API layer maps it to 404 so triage's existing "skill not found or
// inactive" skip branch handles it without needing a new bucket.
var ErrSkillRequiresRemote = errors.New("skill requires a remote repository")

// ErrSkillProfileMismatch is returned by enqueueSkillWith when the caller
// forces a runner profile that does not match the skill's required one.
// The API layer maps it to 400 so the operator gets immediate feedback
// instead of a ghost scan failing on the worker.
var ErrSkillProfileMismatch = errors.New("skill requires a different runner profile")

// ErrRepoFederationOptOut is returned by enqueueSkillWith for a repository
// whose maintainer asked federated instances not to scan it. The gate sits
// on the single enqueue choke point rather than on each caller, so an
// opt-out imported from a peer feed also stops the scheduler, triage
// fan-out and every button on the repo page.
var ErrRepoFederationOptOut = errors.New("repository maintainer opted out of federated scanning")

// ErrFederationClaimPending is returned by enqueueSkillWith when an
// outreach skill is asked to run on a finding a federation peer also holds.
// See refuseClaimedOutreach for why the check sits at enqueue.
var ErrFederationClaimPending = errors.New("a federation peer already holds this finding; coordinate before reporting")

// outreachSkills contact someone outside this instance about a finding and
// mark it reported themselves, so they are the automated half of what the
// outbound claim-check exists to deduplicate.
var outreachSkills = map[string]bool{reportUpstreamSkillName: true, publicIssueSkillName: true}

// ErrInvalidRef is returned by enqueueSkillWith when opts.Ref fails the
// shared ref-charset validation. Mirrors ErrSkillProfileMismatch so the
// API path rejects a bad ref at the boundary (400) instead of enqueueing
// a scan that will fail later at git-clone time.
var ErrInvalidRef = errors.New("invalid git ref")

// ErrInvalidMaxCost is returned by enqueueSkillWith when opts.MaxCostUSD is
// negative, NaN or infinite.
var ErrInvalidMaxCost = errors.New("invalid max cost")

// validateEnqueueInputs checks the caller-supplied ref and cost caps.
func validateEnqueueInputs(opts ScanOpts) error {
	if err := worker.ValidateGitRef(opts.Ref); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRef, err)
	}
	if err := validateMaxCostUSD(opts.MaxCostUSD); err != nil {
		return err
	}
	return validateMaxCostUSD(opts.GroupMaxCostUSD)
}

func validateMaxCostUSD(v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return fmt.Errorf("%w: %v must be a finite number >= 0", ErrInvalidMaxCost, v)
	}
	return nil
}

// ErrInvalidRescanMode is returned by enqueueSkillWith when opts.RescanMode is
// not one of the persisted scan modes. API callers control this value, so the
// API layer maps it to a 400 instead of reporting an internal server failure.
var ErrInvalidRescanMode = errors.New("invalid rescan mode")

// ErrUnknownEgressPolicy is returned by enqueueSkillWith when opts.EgressPolicy
// names no configured scan_egress_policies entry. The browser handlers map it
// to a 422 so a stale form or a retry after the policy was removed fails
// loudly instead of running without the egress the operator asked for.
var ErrUnknownEgressPolicy = errors.New("unknown scan egress policy")

//go:embed templates/*.html
var tmplFS embed.FS

//go:embed static
var staticFS embed.FS

type Server struct {
	DB     *gorm.DB
	Queue  *queue.Queue
	Log    *slog.Logger
	Broker *Broker
	Worker *worker.Worker
	tmpl   *template.Template

	// ModelProxy, when set (-model-proxy), serves worker.ModelProxyPathPrefix
	// for scan containers. It shares the scan-facing /api/ exemption from the
	// browser checks: securityHeaders rejects the host.docker.internal Host
	// every container request carries.
	ModelProxy *worker.ModelProxy

	// ScanEgressPolicies are the sorted scan_egress_policies names the
	// operator may attach to a scan from the repository page. Empty hides the
	// picker and makes enqueueSkillWith refuse any policy name.
	ScanEgressPolicies []string

	MaxAgentAPIOpenScansPerRepository int

	// AllowedHosts are the allowed_hosts entries securityHeaders accepts in
	// the Host header besides the loopback set. That check wraps every route
	// except the scan-token ones under /api/ and the model proxy.
	AllowedHosts []string

	// OperatorToken is the credential the browser UI and /api/v1 require on
	// top of the Host check. Empty refuses every such request.
	OperatorToken string
	// OperatorTokenFile is where OperatorToken is stored, named in the 401
	// so an operator without the cookie can find it.
	OperatorTokenFile string

	// SkillsRepoSHA pins the commit of -skills-repo loaded at startup. Set
	// once by main after loadSkills resolves it; stamped onto every Scan
	// row enqueueSkillWith creates so two runs a week apart can be told
	// apart even if the upstream branch has moved. Empty when -skills-repo
	// is not configured.
	SkillsRepoSHA string

	// Version is the Scrutineer release version shown on the settings page.
	// Release builds inject CalVer at link time; development builds use "dev".
	Version    string
	Commit     string
	CommitDate string

	// MonorepoAttribution mirrors worker.Worker.MonorepoAttribution on the
	// web side so handlers can gate per-subproject attribution (packages,
	// advisories, maintainers, disclosure channel) without reaching through
	// a possibly-nil Worker. Set once by main; default off in tests.
	MonorepoAttribution bool

	// Backend is the canonical -backend value the runner was started with
	// (worker.HarnessName). Set once by main. resumeOpts compares it to
	// Scan.Backend so a retry after switching backends starts fresh instead
	// of passing one harness's session id to another's resume command.
	Backend string

	// EncRecipients is the parsed recipients file; nil disables encrypted
	// export. Supports age X25519, age post-quantum and SSH public keys.
	EncRecipients []age.Recipient
	// EncIdentities decrypts encrypted imports and federation members feeds.
	// Multiple entries support migration and fallback. nil disables decryption.
	EncIdentities []age.Identity

	// FederationSalt is the shared federation secret mixed into
	// interchange finding hashes; empty disables the claim-check
	// endpoint. FederationContact is returned by claim-check on a match;
	// startup refuses a salt without a contact. claimIndex caches the
	// salted hash set claim-check consults; see claimHashSet.
	FederationSalt    string
	FederationContact string
	claimIndex        claimCheckIndex

	// VINCE holds the config-file-only API credential and reporter defaults
	// for native CERT/CC submissions. vinceHTTPClient is injectable so tests
	// can use httptest without changing the credential-bearing config shape.
	VINCE             vince.Config
	vinceHTTPClient   *http.Client
	vinceSubmitMu     sync.Mutex
	Akrites           akrites.Config
	akritesHTTPClient *http.Client
	// FederationPublicFeed and FederationMembersFeed are the git remotes
	// the export job pushes each tier to; FederationImportFeeds are the
	// peer remotes the import job pulls; all three empty leaves the
	// federation job dormant. FederationPeers are peer base URLs asked over
	// POST /claim-check before this instance reports a finding. See
	// docs/interchange.md.
	FederationPublicFeed  string
	FederationMembersFeed string
	FederationImportFeeds []string
	FederationPeers       []string

	// resolvePURL and resolvePURLs map Package URLs to source repository URLs
	// via packages.ecosyste.ms. Field rather than direct call so tests can
	// stub the network lookup.
	resolvePURL  func(ctx context.Context, purl string) string
	resolvePURLs func(ctx context.Context, purls []string) (map[string]string, error)
	resolveSync  bool

	// listBranches enumerates a remote's branches for the add-repo branch
	// picker. Field rather than a direct worker call so tests can stub the
	// network lookup, mirroring resolvePURL.
	listBranches func(ctx context.Context, cloneURL string) ([]string, error)

	// fetchOrgRepos lists every repository in a GitHub org for the
	// org-import path. Field rather than a direct call so tests can stub
	// the network lookup, mirroring resolvePURL and listBranches.
	fetchOrgRepos func(ctx context.Context, org string) ([]OrgRepo, error)

	// resolveRemoteHead returns the commit SHA a repository's HEAD points
	// at, for the scheduler's new-commit check. Field rather than a direct
	// worker call so tests can stub the network lookup.
	resolveRemoteHead func(ctx context.Context, repo db.Repository) (string, error)

	// syncUpstream force-syncs a staging repository from its configured
	// upstream before the scheduler's new-commit check. Field rather than
	// a direct worker call so tests can stub the git traffic.
	syncUpstream func(ctx context.Context, repoURL, upstreamURL string, headTimeout time.Duration) error

	// prefetchEcosystems warms the per-repository ecosyste.ms cache
	// when a new repo is added, in parallel with the triage enqueue. Field
	// rather than a direct call so tests can stub the network fan-out,
	// mirroring resolvePURL and friends.
	prefetchEcosystems func(repoID uint)

	// ecosystemsEnrichment reports whether outbound ecosyste.ms lookups are
	// allowed, so the handlers can say why an import refused. New defaults it
	// on; DisableEcosystems is the only writer. Immutable once serving starts,
	// unlike the settings-page defaults above, so it needs no lock.
	ecosystemsEnrichment bool

	// Runtime defaults a new scan inherits when the caller pins none.
	// Both are seeded at startup from config/flags and mutable via the
	// settings page, so a request can write while another reads. One
	// mutex covers both; the default-model getter falls back to
	// Models[0] and the default-effort getter to builtinDefaultEffort
	// when unset.
	defaultsMu    sync.RWMutex
	defaultModel  string
	defaultEffort string

	skillNamesMu    sync.Mutex
	skillNamesCache []string
	skillNamesTTL   time.Time

	// toolMeta caches the scanner-tool and container runtime versions shown on
	// the settings page. Gathering them shells out to the runtime, so it is
	// cached behind a TTL to keep the page DB-fast on repeat loads.
	toolMetaMu    sync.Mutex
	toolMetaCache toolMetadata
	toolMetaTTL   time.Time

	// agentEnqueueMu makes check-then-enqueue flows atomic within this server
	// process, including scan-token API deduplication and automatic fan-out.
	agentEnqueueMu sync.Mutex

	// repoFederationLocks serialises, per repository, recording a federation
	// opt-out against the scheduler firing that repository. See
	// lockRepoFederation. repoFederationMu guards the map itself, not the
	// sections.
	repoFederationMu    sync.Mutex
	repoFederationLocks map[uint]*sync.Mutex

	// runnerStatus is the result of the boot-time runner-image staleness check
	// (issue #337), set once by main shortly after startup and read by the
	// settings page to render the stale-image banner. The zero value renders
	// nothing, so reads before the check completes are safe.
	runnerStatusMu sync.Mutex
	runnerStatus   worker.RunnerImageStatus

	// chatRunner executes one chat turn. Constructed in New from the worker's
	// runner; nil when no runner is configured, in which case the
	// chat handlers refuse gracefully. Tests substitute a stub.
	chatRunner chatTurnRunner
	// chatActive guards against two concurrent turns on the same conversation:
	// each would --resume the same session at once and interleave replies. A
	// conversation id is present while its turn runs.
	chatMu     sync.Mutex
	chatActive map[uint]struct{}
	// chatSlots bounds concurrent chat turns across all conversations: each
	// spawns its own agent container, and the per-conversation lock alone
	// would let one analyst's open tabs outnumber the whole scan pipeline.
	// Sized at construction from half the queue's concurrency, so a later
	// Reconfigure does not move the chat ceiling.
	chatSlots chan struct{}
	// spawnTurn runs a chat turn in the background. Field rather than a direct
	// `go s.runChatTurn(...)` so tests can run it synchronously.
	spawnTurn func(convID uint, message string)
}

// SetRunnerImageStatus records the boot-time runner-image staleness result so
// the settings page can surface it. Called once from main after the background
// check finishes.
func (s *Server) SetRunnerImageStatus(st worker.RunnerImageStatus) {
	s.runnerStatusMu.Lock()
	defer s.runnerStatusMu.Unlock()
	s.runnerStatus = st
}

// runnerImageStatus returns the last recorded staleness result, or the zero
// value (Stale=false) when the check has not run or found nothing to report.
func (s *Server) runnerImageStatus() worker.RunnerImageStatus {
	s.runnerStatusMu.Lock()
	defer s.runnerStatusMu.Unlock()
	return s.runnerStatus
}

// displaySeverity maps any known casing of a severity string to its
// canonical Title-case form. Advisory rows come from
// advisories.ecosyste.ms upper-cased and use MODERATE; findings use
// Title case with Medium.
func displaySeverity(s string) string {
	switch s {
	case "Critical", "CRITICAL":
		return "Critical"
	case "High", "HIGH":
		return "High"
	case "Medium", "MEDIUM", "MODERATE":
		return "Medium"
	case "Low", "LOW":
		return "Low"
	}
	return s
}

// tmplSince renders a timestamp as "<duration> ago", accepting a time.Time
// or *time.Time and yielding "" for nil/zero values.
//
// The elapsed time is baked in at render time, so a running scan's row would
// otherwise read "0s ago" for its whole run. Carrying the instant itself in a
// <time datetime> lets static/app.js recount it every second, which is what
// makes the value climb without a request. Both halves are generated (RFC 3339
// and humanDuration's digits), so neither can inject markup.
func tmplSince(v any) template.HTML {
	var t time.Time
	switch x := v.(type) {
	case time.Time:
		t = x
	case *time.Time:
		if x == nil {
			return ""
		}
		t = *x
	default:
		return ""
	}
	if t.IsZero() {
		return ""
	}
	// data-elapsed is what app.js keys on, so it only ever recounts values that
	// mean "this long ago" and leaves any other <time> alone.
	return template.HTML(fmt.Sprintf(`<time datetime="%s" data-elapsed>%s ago</time>`,
		t.UTC().Format(time.RFC3339), humanDuration(time.Since(t))))
}

// tmplBytes renders a byte count with a binary unit suffix (B, KB, MB, ...).
func tmplBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// defaultResolveRemoteHead is the production resolveRemoteHead: it resolves a
// repository's remote HEAD, using the local path for file-backed repos.
func defaultResolveRemoteHead(ctx context.Context, repo db.Repository) (string, error) {
	url := repo.URL
	if repo.IsLocal() {
		url = repo.LocalPath()
	}
	return worker.ResolveRemoteHead(ctx, url)
}

func New(gdb *gorm.DB, q *queue.Queue, log *slog.Logger, broker *Broker, w *worker.Worker) (*Server, error) {
	funcs := template.FuncMap{
		"since": tmplSince,
		"until": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return ""
			}
			if d := time.Until(*t); d > 0 {
				return "in " + humanDuration(d)
			}
			return "due"
		},
		"dur":      humanDuration,
		"usd":      formatUSD,
		"pct":      formatPct,
		statusKey:  func(s db.ScanStatus) string { return string(s) },
		"fstatus":  func(s db.FindingLifecycle) string { return string(s) },
		"fsteps":   findingLifecycleSteps,
		"sevlabel": displaySeverity,
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[kv[i].(string)] = kv[i+1]
			}
			return m
		},
		"list":      func(xs ...string) []string { return xs },
		"contains":  slices.Contains[[]string, string],
		"len64":     tmplLen64,
		"sortkey":   sortKey,
		"riskflags": db.PackageRiskFlags,
		"risklabel": db.PackageRiskFlagLabel,
		"cwename": func(id string) string {
			if _, c, ok := LookupCWE(id); ok {
				return c.Name
			}
			return ""
		},
		"catlabel": CategoryLabel,
		"unmark":   unmark,
		"cwecat": func(id string) string {
			if _, c, ok := LookupCWE(id); ok {
				return c.Category
			}
			return ""
		},
		"md":         renderMarkdown,
		"mdPoC":      renderPoCMarkdown,
		"jsontree":   jsonTree,
		"prettyjson": prettyJSON,
		"bignum":     bignum,
		"lookup": func(m any, key string) uint {
			if mm, ok := m.(map[string]uint); ok {
				return mm[key]
			}
			return 0
		},
		"locurl":         templateLocationURL,
		"forgeBlobURL":   forgeBlobURL,
		"forgeCommitURL": forgeCommitURL,
		"domain": func(u string) string {
			u = strings.TrimPrefix(u, "https://")
			u = strings.TrimPrefix(u, "http://")
			if i := strings.IndexByte(u, '/'); i >= 0 {
				u = u[:i]
			}
			return u
		},
		"trimscheme": func(u string) string {
			for _, p := range []string{"https://", "http://", "git@", "ssh://"} {
				u = strings.TrimPrefix(u, p)
			}
			return strings.TrimSuffix(u, ".git")
		},
		"crumbs": func(kv ...string) []map[string]string {
			var out []map[string]string
			for i := 0; i+1 < len(kv); i += 2 {
				out = append(out, map[string]string{"Label": kv[i], "URL": kv[i+1]})
			}
			return out
		},
		"short": func(s string) string {
			const n = 12
			if len(s) > n {
				return s[:n]
			}
			return s
		},
		"shortref": shortRef,
		"bytes":    tmplBytes,
		"repoReportFilename": func(repo db.Repository, upstream bool) string {
			return repoReportFilename(&repo, upstream)
		},
		"scanReportFilename": func(scan db.Scan) string {
			return scanReportFilename(&scan)
		},
		"findingReportFilename": func(repo db.Repository, f db.Finding) string {
			return findingReportFilename(&repo, &f)
		},
		"findingDisclosureMarkdownFilename": func(repo db.Repository, f db.Finding) string {
			return findingDisclosureMarkdownFilename(&repo, &f)
		},
		"focus": scanFocus,
	}
	t, err := template.New("").Funcs(funcs).ParseFS(tmplFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	if _, err := getCSAFSchema(); err != nil {
		return nil, fmt.Errorf("load csaf schema: %w", err)
	}
	s := &Server{DB: gdb, Queue: q, Log: log, Broker: broker, Worker: w, tmpl: t,
		resolvePURL: resolvePURLRepo, listBranches: worker.ListRemoteBranches,
		resolvePURLs:      worker.ResolvePURLRepositoryURLs,
		fetchOrgRepos:     fetchGitHubOrgRepos,
		resolveRemoteHead: defaultResolveRemoteHead,
		syncUpstream:      w.SyncUpstream}
	s.prefetchEcosystems = s.ecosystemsPrefetch
	s.ecosystemsEnrichment = true
	s.chatActive = map[uint]struct{}{}
	s.chatSlots = make(chan struct{}, chatTurnSlots(q))
	s.spawnTurn = func(convID uint, message string) { go s.runChatTurn(convID, message) }
	if w != nil {
		w.OnFindingCreated = s.autoEnqueueRevalidate
		w.OnRevalidateVerdict = s.autoChainVerifyAfterRevalidate
		w.OnScanFinalized = s.onScanFinalized
		// Only the dedup pass, not the whole onScanFinalized fan-out: a scan
		// that timed out or was cancelled has no committed analysis to update
		// a threat model or seed a config from. Dedup is the one consumer
		// that cares purely about the cohort having drained.
		w.OnScanGroupSettled = s.autoEnqueueFindingDedup
		w.OnScanFailed = s.autoEnqueueFocusAreaDeepDives
		if w.Runner != nil {
			s.chatRunner = &worker.ChatRunner{Runner: w.Runner, DB: gdb, DataDir: w.DataDir, PrepareSrc: w.PrepareSrc}
		}
	}
	return s, nil
}

// DisableEcosystems turns off every outbound ecosyste.ms lookup this layer
// makes. It neuters the two seams that reach the network as well as recording
// the flag the handlers report on, so a future caller that reaches a seam
// without repeating the handler-level check still cannot make a request the
// operator opted out of.
func (s *Server) DisableEcosystems() {
	s.ecosystemsEnrichment = false
	s.prefetchEcosystems = nil
	s.resolvePURL = func(context.Context, string) string { return "" }
	s.resolvePURLs = func(context.Context, []string) (map[string]string, error) { return nil, nil }
}

// ecosystemsPrefetch warms the ecosyste.ms cache for a freshly added repo in a
// detached goroutine: the HTTP request that created the repo returns
// immediately while the fetch runs on its own timeout. Best-effort.
func (s *Server) ecosystemsPrefetch(repoID uint) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), worker.EcosystemsPrefetchTimeout)
		defer cancel()
		if err := worker.RefreshEcosystems(ctx, s.DB, repoID, false, s.Log); err != nil {
			s.Log.Warn("ecosystems prefetch failed", "repo", repoID, "err", err)
		}
	}()
}

// repoEcosystemsRefresh refetches every ecosyste.ms source for one repository regardless of TTL.
func (s *Server) repoEcosystemsRefresh(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}
	if !s.ecosystemsEnrichment || s.prefetchEcosystems == nil {
		http.Error(w, "ecosyste.ms enrichment is disabled", http.StatusConflict)
		return
	}
	if repo.IsLocal() {
		http.Error(w, "local repositories have no ecosyste.ms data", http.StatusUnprocessableEntity)
		return
	}
	s.prefetchEcosystems(repo.ID)
	setFlash(w, Flash{Category: successKey, Title: "Refreshing ecosyste.ms data"})
	s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", s.events)
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /repositories", s.repoList)
	mux.HandleFunc("GET /repositories/new", s.repoNew)
	mux.HandleFunc("GET /investigations/new", s.investigationNew)
	mux.HandleFunc("POST /investigations", s.investigationCreate)
	mux.HandleFunc("GET /repositories/branches", s.repoBranches)
	mux.HandleFunc("POST /repositories", s.repoCreate)
	mux.HandleFunc("POST /repositories/bulk", s.repoBulkCreate)
	mux.HandleFunc("POST /repositories/org", s.repoOrgImport)
	mux.HandleFunc("GET /repositories/{id}", s.repoShow)
	mux.HandleFunc("GET /repositories/{id}/scans", s.repoScansFragment)
	mux.HandleFunc("POST /repositories/{id}/alternatives", s.repoPackageAlternativeCreate)
	mux.HandleFunc("POST /repositories/{id}/alternatives/{alternative_id}/delete", s.repoPackageAlternativeDelete)
	mux.HandleFunc("POST /repositories/{id}/expected", s.repoExpectedFindingCreate)
	mux.HandleFunc("POST /repositories/{id}/expected/{expected_id}/delete", s.repoExpectedFindingDelete)
	mux.HandleFunc("GET /repositories/{id}/blob/{commit}/{path...}", s.repoBlob)
	mux.HandleFunc("GET /repositories/{id}/report.md", s.repoReport)
	mux.HandleFunc("POST /repositories/{id}/scan", s.repoScan)
	mux.HandleFunc("POST /repositories/{id}/scan-all", s.repoScanAll)
	mux.HandleFunc("POST /repositories/{id}/validate-fix", s.validateFix)
	mux.HandleFunc("POST /repositories/{id}/delete", s.repoDelete)
	mux.HandleFunc("POST /repositories/{id}/disclosure-channel", s.repoDisclosureChannel)
	mux.HandleFunc("GET /repositories/{id}/subprojects/{sub}", s.subprojectShow)
	mux.HandleFunc("POST /repositories/{id}/subprojects/{sub}/disclosure-channel", s.subprojectDisclosureChannel)
	mux.HandleFunc("POST /repositories/{id}/federation-opt-out", s.repoFederationOptOut)
	mux.HandleFunc("POST /repositories/{id}/schedule", s.repoScheduleUpdate)
	mux.HandleFunc("POST /repositories/{id}/ecosystems/refresh", s.repoEcosystemsRefresh)
	mux.HandleFunc("POST /repositories/{id}/threat-model", s.repoThreatModelSave)
	mux.HandleFunc("POST /repositories/{id}/threat-model/run", s.repoThreatModelRun)
	mux.HandleFunc("POST /repositories/{id}/threat-model/clear", s.repoThreatModelClear)
	mux.HandleFunc("POST /repositories/{id}/scan-config", s.repoScanConfigSave)
	mux.HandleFunc("POST /repositories/{id}/scan-config/ignored-paths", s.repoIgnoredPathAdd)
	mux.HandleFunc("POST /repositories/{id}/scan-config/ignored-paths/delete", s.repoIgnoredPathDelete)
	mux.HandleFunc("POST /repositories/{id}/scan-config/clear", s.repoScanConfigClear)
	mux.HandleFunc("GET /scans", s.jobs)
	mux.HandleFunc("GET /orgs", s.orgsList)
	mux.HandleFunc("GET /orgs/{login}", s.orgShow)
	mux.HandleFunc("GET /orgs/{login}/findings.md", s.orgReport)
	mux.HandleFunc("GET /orgs/{login}/summary.md", s.orgSummary)
	mux.HandleFunc("GET /maintainers", s.maintainersList)
	mux.HandleFunc("GET /maintainers/{id}", s.maintainerShow)
	mux.HandleFunc("POST /maintainers/{id}", s.maintainerUpdate)
	mux.HandleFunc("POST /maintainers/{id}/do-not-contact", s.maintainerDoNotContact)
	mux.HandleFunc("GET /findings", s.findings)
	mux.HandleFunc("GET /findings/lifecycle", s.findingLifecycleGuide)
	mux.HandleFunc("GET /benchmark", s.benchmark)
	mux.HandleFunc("GET /benchmark/comparison.csv", s.benchmarkComparisonCSV)
	mux.HandleFunc("POST /benchmark/runs", s.benchmarkRun)
	mux.HandleFunc("GET /audit", s.auditPage)
	mux.HandleFunc("POST /findings/{id}/reviews", s.findingReviewCreate)
	mux.HandleFunc("GET /findings/{id}", s.findingShow)
	mux.HandleFunc("GET /findings/{id}/report.md", s.findingReport)
	mux.HandleFunc("GET /findings/{id}/disclosure.md", s.findingDisclosureMarkdown)
	mux.HandleFunc("GET /findings/{id}/csaf.json", s.findingCSAF)
	mux.HandleFunc("GET /findings/{id}/osv.json", s.findingOSV)
	mux.HandleFunc("GET /findings/{id}/disclosure.html", s.findingDisclosureHTML)
	mux.HandleFunc("GET /findings/{id}/vince", s.findingVINCEPreview)
	mux.HandleFunc("POST /findings/{id}/vince", s.findingVINCESubmit)
	mux.HandleFunc("GET /findings/{id}/akrites", s.findingAkritesPreview)
	mux.HandleFunc("POST /findings/{id}/akrites", s.findingAkritesSubmit)
	mux.HandleFunc("POST /findings/{id}/status", s.findingStatus)
	mux.HandleFunc("POST /findings/{id}/exploited-in-wild", s.findingExploitedInWild)
	mux.HandleFunc("POST /findings/{id}/verify", s.findingVerify)
	mux.HandleFunc("POST /findings/{id}/critic", s.findingCritic)
	mux.HandleFunc("POST /repositories/{id}/verify-all", s.repoVerifyAll)
	mux.HandleFunc("POST /findings/{id}/disclose", s.findingDisclose)
	mux.HandleFunc("POST /findings/{id}/public-issue", s.findingPublicIssue)
	mux.HandleFunc("POST /findings/{id}/mitigate", s.findingMitigate)
	mux.HandleFunc("POST /findings/{id}/minimize", s.findingMinimize)
	mux.HandleFunc("POST /findings/{id}/patch", s.findingPatchRun)
	mux.HandleFunc("POST /findings/{id}/reattack", s.findingReattackRun)
	mux.HandleFunc("POST /findings/{id}/exposure", s.findingExposureRun)
	mux.HandleFunc("POST /findings/{id}/dependents/{dependent_id}/campaign", s.findingDependentCampaignUpdate)
	mux.HandleFunc("GET /findings/{id}/patch.diff", s.findingPatchDownload)
	mux.HandleFunc("GET /findings/{id}/bundle.tar.gz", s.findingBundleDownload)
	mux.HandleFunc("POST /findings/{id}/notes", s.findingNotes)
	mux.HandleFunc("POST /findings/{id}/fields", s.findingFields)
	mux.HandleFunc("POST /findings/{id}/disclosure-draft", s.findingDisclosureDraftSave)
	mux.HandleFunc("POST /findings/{id}/communications", s.findingCommunications)
	mux.HandleFunc("POST /findings/{id}/references", s.findingReferences)
	mux.HandleFunc("POST /findings/{id}/labels", s.findingLabels)
	mux.HandleFunc("POST /dependencies/{id}/scan", s.depScan)
	mux.HandleFunc("POST /dependents/{id}/scan", s.dependentScan)

	mux.HandleFunc("POST /repositories/{id}/conversations", s.conversationCreateRepo)
	mux.HandleFunc("POST /findings/{id}/conversations", s.conversationCreateFinding)
	mux.HandleFunc("GET /conversations/{id}", s.conversationShow)
	mux.HandleFunc("POST /conversations/{id}/messages", s.conversationMessage)
	mux.HandleFunc("POST /conversations/{id}/delete", s.conversationDelete)
	mux.HandleFunc("GET /packages", s.packages)
	mux.HandleFunc("GET /packages/{id}", s.packageShow)
	mux.HandleFunc("GET /advisories", s.advisoriesList)
	mux.HandleFunc("GET /advisories/{id}/certificate.json", s.advisoryCertificateDownload)
	mux.HandleFunc("GET /scans/{id}", s.scanShow)
	mux.HandleFunc("GET /scans/{id}/report.md", s.scanReport)
	mux.HandleFunc("POST /scans/{id}/retry", s.scanRetry)
	mux.HandleFunc("POST /scans/{id}/resume", s.scanResume)
	mux.HandleFunc("POST /scans/pause-queued", s.scansPauseQueued)
	mux.HandleFunc("POST /scans/resume-paused", s.scansResumePaused)
	mux.HandleFunc("POST /scans/retry-failed", s.scansRetryFailed)
	mux.HandleFunc("POST /scans/cancel-all", s.scansCancelAll)
	mux.HandleFunc("POST /scans/{id}/cancel", s.scanCancel)
	mux.HandleFunc("GET /scans/{id}/log", s.scanLog)
	mux.HandleFunc("GET /usage", s.usage)
	mux.HandleFunc("GET /reporting", s.reporting)
	mux.HandleFunc("GET /reporting/report.csv", s.reportingCSV)
	mux.HandleFunc("GET /reporting/report.json", s.reportingJSON)
	mux.HandleFunc("GET /experiments", s.experiments)
	mux.HandleFunc("POST /experiments/assessments", s.candidateAssessmentCreate)
	mux.HandleFunc("POST /experiments/decisions", s.candidateDecisionCreate)
	s.registerSBOMRoutes(mux)
	mux.HandleFunc("GET /skills", s.skillsList)
	mux.HandleFunc("GET /skills/new", s.skillNew)
	mux.HandleFunc("POST /skills", s.skillCreate)
	mux.HandleFunc("GET /skills/{id}", s.skillShow)
	mux.HandleFunc("GET /skills/{id}/edit", s.skillEdit)
	mux.HandleFunc("POST /skills/{id}", s.skillUpdate)
	mux.HandleFunc("POST /repositories/{id}/skill-scan", s.skillRun)
	mux.HandleFunc("GET /settings", s.settingsShow)
	mux.HandleFunc("POST /settings/theme", s.settingsUpdateTheme)
	mux.HandleFunc("POST /settings/model", s.settingsUpdateModel)
	mux.HandleFunc("POST /settings/effort", s.settingsUpdateEffort)
	mux.HandleFunc("POST /settings/color-scheme", s.settingsUpdateColorScheme)
	mux.HandleFunc("POST /settings/concurrency", s.settingsUpdateConcurrency)
	mux.HandleFunc("POST /settings/runner/restart", s.settingsRestartRunner)
	mux.HandleFunc("POST /settings/max-turns", s.settingsUpdateMaxTurns)
	mux.HandleFunc("POST /settings/scan-schedule", s.settingsUpdateScanSchedule)

	// API routes get bearer-auth middleware and skip the browser CSRF checks;
	// skills call these from inside a scan workspace, not from a browser.
	// /api/v1/* are the operator's export, import and delete endpoints and
	// share the browser's boundary: the Host check plus the operator token;
	// see threatmodel.md.
	root := http.NewServeMux()
	root.Handle("/api/v1/", s.securityHeaders(s.requireOperator(http.StripPrefix(exportPrefix, s.exportHandler()))))
	// Reachable without the operator token: the login page has to be, and
	// claim-check is called by federation peers through a reverse proxy.
	root.Handle("GET /static/", s.securityHeaders(http.FileServerFS(staticFS)))
	root.Handle("GET /login", s.securityHeaders(http.HandlerFunc(s.login)))
	// No method in the pattern: the handler 404s non-POST itself so a
	// federation-capable build cannot be fingerprinted by the 405 the
	// mux would otherwise answer.
	root.Handle("/claim-check", s.securityHeaders(http.HandlerFunc(s.claimCheck)))
	// More specific than "/api/", so it wins the mux match and gets its own
	// access rule rather than the scan-token auth apiHandler applies; see
	// openAPISpecHandler.
	root.Handle("GET /api/openapi.yaml", s.openAPISpecHandler())
	root.Handle("/api/", s.apiHandler())
	if s.ModelProxy != nil {
		root.Handle(worker.ModelProxyPathPrefix+"/", s.ModelProxy)
	}
	root.Handle("/", s.securityHeaders(s.requireOperator(mux)))
	return logRequests(s.Log, root)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	nav := navKey(r.URL.Path)
	data["Nav"] = nav
	// Pages without their own PageTitle take their sidebar section's name.
	if _, ok := data[pageTitleKey]; !ok {
		data[pageTitleKey] = navTitles[nav]
	}
	data["Theme"] = resolveTheme(r)
	data["ColorScheme"] = resolveColorScheme(r)
	// The request URI a live page re-requests to refresh its own list fragment,
	// filters, sort and page included.
	data["SelfURL"] = r.URL.RequestURI()
	// Only a full page render pops the flash. The list fragments served to htmx
	// carry no #toaster, so consuming it there would swallow the message the
	// full render that a POST is redirecting to is about to show.
	if !isHX(r) {
		data["Flash"] = popFlash(w, r)
	}
	// Seed the sorter with the handler's EFFECTIVE sort (data["Sort"]) rather
	// than the raw ?sort param. That token is already the sanitized, defaulted
	// sort the ORDER BY actually used, so folding it in makes a default or
	// sanitized sort mark its column active (aria-sort + arrow) and makes the
	// first header click flip direction instead of silently repeating the
	// default. When ?sort is a valid explicit token the two agree, so this is a
	// no-op there; non-index pages set no "Sort" and keep the raw query.
	sorterQuery := r.URL.Query()
	if eff, ok := data["Sort"].(string); ok && eff != "" {
		sorterQuery.Set("sort", eff)
	}
	data["Sorter"] = sortCtx{path: r.URL.Path, query: sorterQuery}
	// Render into a buffer first. ExecuteTemplate writes incrementally, so
	// executing straight into the ResponseWriter commits a 200 and part of the
	// page before a mid-template error is known; the http.Error below then
	// cannot change the status and only appends plain text to half-rendered
	// HTML. Buffering keeps the failure path able to send a clean 500.
	buf := renderBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		// One outsized page (a long findings list) would otherwise pin its
		// capacity in the pool for the process lifetime, so oversized buffers
		// are dropped instead of recycled.
		if buf.Cap() <= maxPooledRenderBuf {
			renderBufPool.Put(buf)
		}
	}()

	if err := s.tmpl.ExecuteTemplate(buf, name, data); err != nil {
		s.Log.Error("render", "tmpl", name, "err", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	if _, err := buf.WriteTo(w); err != nil {
		// Headers and status are already sent, so this can only be logged:
		// the client hung up or the connection broke mid-write.
		s.Log.Error("render write", "tmpl", name, "err", err)
	}
}

// render() runs on every page load, so the buffers are pooled rather than
// allocated per request.
var renderBufPool = sync.Pool{
	New: func() any { return new(bytes.Buffer) },
}

// Buffers larger than this are dropped rather than returned to the pool.
const maxPooledRenderBuf = 1 << 20

// Flash is a one-shot message carried across a redirect via the "flash"
// cookie and rendered server-side into #toaster on the next page load.
type Flash struct {
	Category    string `json:"c"`
	Title       string `json:"t"`
	Description string `json:"d,omitempty"`
	Href        string `json:"h,omitempty"`
	Label       string `json:"l,omitempty"`
}

func setFlash(w http.ResponseWriter, f Flash) {
	b, _ := json.Marshal(f)
	http.SetCookie(w, &http.Cookie{
		Name:     "flash",
		Value:    base64.RawURLEncoding.EncodeToString(b),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func popFlash(w http.ResponseWriter, r *http.Request) *Flash {
	c, err := r.Cookie("flash")
	if err != nil || c.Value == "" {
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: "flash", Path: "/", MaxAge: -1})
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return nil
	}
	var f Flash
	if json.Unmarshal(raw, &f) != nil {
		return nil
	}
	return &f
}

// navKey maps a request path to the sidebar item that should be marked
// aria-current. Paths not in the table fall through to the repositories
// index, which is also the home page.
func navKey(path string) string {
	for _, p := range []struct{ prefix, key string }{
		{"/settings", "settings"}, {"/usage", "usage"}, {"/reporting", "reporting"}, {"/experiments", "experiments"}, {"/skills", "skills"}, {"/maintainers", "maintainers"},
		{"/orgs", "orgs"}, {"/packages", "packages"}, {"/advisories", "advisories"},
		{"/findings", "findings"}, {"/benchmark", "benchmark"}, {"/scans", "scans"}, {"/sboms", "sboms"}, {"/audit", "audit"},
	} {
		if strings.HasPrefix(path, p.prefix) {
			return p.key
		}
	}
	return "repos"
}

const pageTitleKey = "PageTitle"

// navTitles gives each sidebar section its default document title.
var navTitles = map[string]string{
	"repos": "Repositories", "orgs": "Organizations", "findings": "Findings",
	"benchmark": "Benchmark", "packages": "Packages", "sboms": "SBOMs",
	"advisories": "Advisories", "maintainers": "Maintainers", "scans": "Scans",
	"audit": "Audit", "skills": "Skills", "usage": "Usage",
	"reporting": "Reporting", "experiments": "Experiments", "settings": "Settings",
}

func isHX(r *http.Request) bool { return r.Header.Get("HX-Request") != "" }

// redirect sends a 303 for plain form posts and HX-Redirect for htmx
// requests, so every POST handler works with or without javascript.
func (s *Server) redirect(w http.ResponseWriter, r *http.Request, path string) {
	if isHX(r) {
		w.Header().Set("HX-Redirect", path)
		// htmx assigns HX-Redirect to location.href, and a target that only
		// adds a fragment to the current page scrolls instead of reloading it.
		if base, _, ok := strings.Cut(path, "#"); ok {
			if cur, err := url.Parse(r.Header.Get("HX-Current-URL")); err == nil && cur.RequestURI() == base {
				w.Header().Set("HX-Refresh", "true")
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	s.repoList(w, r)
}

const (
	perPage     = 20
	defaultSort = "newest"
	// tabRowCap bounds per-tab collections on detail pages (repo Findings,
	// Dependencies, Dependents, Advisories; SBOM Findings/Advisories). The
	// tabs are summary views: when a repo has more rows than this, the page
	// shows the first N with a count and a link to the full filtered index.
	tabRowCap = 200
	// historyRowCap bounds the FindingHistory list on a finding page. A
	// finding observed across hundreds of rescans accumulates one row each;
	// only the most recent are useful inline.
	historyRowCap  = 100
	statusKey      = "status"
	allStatusValue = "all"
	errorKey       = "error"
	successKey     = "success"
	warningKey     = "warning"
	// sortRepository and sortSeverity are the shared sort options used by
	// the findings, scans, advisories, and SBOM indexes.
	sortRepository = "repository"
	sortSeverity   = "severity"
)

// tmplLen64 is the len64 template func: returns len(v) as an int64 for
// comparison against COUNT(*)-typed totals. Non-len-able or nil values
// return 0 instead of panicking so a stray template arg renders as
// "not capped" rather than 500ing the page.
func tmplLen64(v any) int64 {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice, reflect.Array, reflect.Map, reflect.String, reflect.Chan:
		return int64(rv.Len())
	}
	return 0
}

type Page struct {
	N     int
	Pages int
	Total int64
	Path  string
	Query url.Values
}

func (p Page) href(n int) string {
	q := url.Values{}
	maps.Copy(q, p.Query)
	q.Set("page", strconv.Itoa(n))
	return p.Path + "?" + q.Encode()
}

func (p Page) PrevURL() string { return p.href(p.N - 1) }
func (p Page) NextURL() string { return p.href(p.N + 1) }

func paginate(r *http.Request, total int64) Page {
	n, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if n < 1 {
		n = 1
	}
	pages := int((total + perPage - 1) / perPage)
	return Page{N: n, Pages: pages, Total: total, Path: r.URL.Path, Query: r.URL.Query()}
}

// repoListFields is the complete Repository surface rendered by
// repo_list.html. Querying into this narrow type makes GORM derive the SELECT
// list from the template's data contract while keeping the potentially large
// Repository cache fields out. A template reference to an unlisted field then
// fails loudly instead of silently rendering an unhydrated zero value.
type repoListFields struct {
	ID         uint
	URL        string
	Languages  string
	Health     db.RepositoryHealth
	CloneError string
	DiskBytes  int64
	Origin     string
}

type repoRow struct {
	repoListFields
	LastScan      *db.Scan
	StatusScan    *db.Scan
	FindingsTotal int
	// Branches lists the distinct non-default refs this repo has been
	// scanned on, for the branch tags next to its name. Empty when every
	// scan ran on the default branch.
	Branches []string
}

// distinctLanguages returns the sorted set of individual language names
// across every repository. Repository.Languages is a ", "-joined string
// written by the metadata/repo-overview parsers, so the dropdown has to
// split it rather than DISTINCT the column, otherwise every combination
// (and ordering) of languages becomes its own filter option.
func distinctLanguages(gdb *gorm.DB) []string {
	var raw []string
	gdb.Model(&db.Repository{}).Where("languages != ''").Distinct("languages").Pluck("languages", &raw)
	seen := map[string]struct{}{}
	for _, joined := range raw {
		for l := range strings.SplitSeq(joined, ",") {
			if l = strings.TrimSpace(l); l != "" {
				seen[l] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for l := range seen {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

func (s *Server) repoList(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("view") == "priorities" {
		s.repoPriorities(w, r)
		return
	}
	q := s.DB.Model(&db.Repository{})
	lang := r.URL.Query().Get("language")
	if lang != "" {
		// languages is a ", "-joined list; wrapping both sides lets one
		// LIKE match start/middle/end/only without four OR clauses.
		q = q.Where("LOWER(', ' || languages || ', ') LIKE LOWER(?)", "%, "+lang+", %")
	}
	origin := validOrigin(r.URL.Query().Get("origin"))
	if origin != "" {
		q = q.Where("origin = ?", origin)
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	if search != "" {
		like := "%" + search + "%"
		q = q.Where("LOWER(name) LIKE LOWER(?) OR LOWER(url) LIKE LOWER(?) OR LOWER(full_name) LIKE LOWER(?) OR LOWER(description) LIKE LOWER(?)",
			like, like, like, like)
	}

	sortCol, dir := splitSort(r.URL.Query().Get("sort"))
	const nameSort = "name"
	switch sortCol {
	case nameSort:
		q = q.Order(orderByExpr(nameSort, dir, false))
	case "stars":
		q = q.Order(orderByExpr("stars", dir, true))
	case "language":
		q = q.Order(orderByExpr("languages", dir, false)).Order("name")
	case "size":
		q = q.Order(orderByExpr("disk_bytes", dir, true)).Order("updated_at desc")
	case "findings":
		// Correlated subquery keeps the existing Count/Find chain intact
		// (a JOIN+GROUP BY would change what Count(&total) returns). Low-
		// thousands of repos so the per-row subselect is fine on sqlite.
		// Scanner-skill findings (zizmor, semgrep, …) are excluded so the
		// list reflects curated audit output, matching the repo Findings tab.
		// orderByExpr keeps the request out of the raw-subquery clause.
		q = q.Order(orderByExpr("("+deepDiveFindingsCountSQL+")", dir, true)).Order("updated_at desc")
	case "scanned":
		// Order by each repo's latest scan id (the row the Last scan column
		// renders), most-recent first by default; never-scanned repos (NULL)
		// sort last under DESC. Correlated subquery, like the findings case.
		q = q.Order(orderByExpr("(SELECT MAX(id) FROM scans WHERE scans.repository_id = repositories.id AND scans.candidate_of_scan_id IS NULL)", dir, true)).Order("updated_at desc")
	case statusKey:
		// Order by the same rank the scans index uses: the denormalised
		// status_priority column (0=running .. 3=terminal), lowest-first by
		// default so active repos surface. COALESCE pushes never-scanned repos
		// last. The Status badge is computed live for display, but sorting can
		// use the indexed column, exactly as /scans does.
		q = q.Order(orderByExpr("COALESCE((SELECT MIN(status_priority) FROM scans WHERE scans.repository_id = repositories.id AND scans.candidate_of_scan_id IS NULL), 99)", dir, false)).Order("updated_at desc")
	default:
		sortCol, dir = defaultSort, ""
		q = q.Order("updated_at desc")
	}
	sort := joinSort(sortCol, dir)

	var total int64
	q.Count(&total)
	page := paginate(r, total)

	var repos []repoListFields
	q.Limit(perPage).Offset((page.N - 1) * perPage).Find(&repos)

	// Batch-load findings count and last scan per page (N rows) rather
	// than per-repo (N rows × 2 queries). For 20 rows per page this
	// collapses 40 queries into 2.
	repoIDs := make([]uint, 0, len(repos))
	for _, r := range repos {
		repoIDs = append(repoIDs, r.ID)
	}
	findingCounts := map[uint]int{}
	if len(repoIDs) > 0 {
		type rowCount struct {
			RepositoryID uint
			N            int
		}
		var counts []rowCount
		// Scope to deep-dive findings only so the column matches the repo
		// page's Findings tab; scanner output (zizmor/semgrep) is reachable
		// via that repo's Scanners tab.
		s.DB.Model(&db.Finding{}).
			Select("repository_id, COUNT(*) AS n").
			Where("repository_id IN ?", repoIDs).
			Where("scan_id IN (?)", findingsScanIDs(s.DB)).
			Where("status NOT IN ?", db.ClosedFindingLifecycles).
			Group("repository_id").
			Scan(&counts)
		for _, c := range counts {
			findingCounts[c.RepositoryID] = c.N
		}
	}
	lastScans := map[uint]*db.Scan{}
	if len(repoIDs) > 0 {
		// For each repo, the latest scan. A single query using a grouped
		// subquery avoids one-query-per-row.
		var scans []db.Scan
		s.DB.Raw(`
			SELECT s.* FROM scans s
			JOIN (SELECT repository_id, MAX(id) AS max_id FROM scans
				WHERE repository_id IN ? AND candidate_of_scan_id IS NULL GROUP BY repository_id) latest
			ON latest.max_id = s.id
		`, repoIDs).Scan(&scans)
		for i := range scans {
			lastScans[scans[i].RepositoryID] = &scans[i]
		}
	}
	statusScans := map[uint]*db.Scan{}
	if len(repoIDs) > 0 {
		// Status badge prefers active work over recency, so an older running
		// scan outranks a newer queued one. Rank from status, not the
		// denormalized status_priority (which can go stale); keep in lockstep
		// with db.StatusPriorityFor.
		var scans []db.Scan
		s.DB.Raw(`
			SELECT * FROM (
				SELECT s.*, ROW_NUMBER() OVER (
					PARTITION BY s.repository_id
					ORDER BY CASE s.status
						WHEN ? THEN 0
						WHEN ? THEN 1
						WHEN ? THEN 2
						ELSE 3
					END, s.id DESC
				) AS rn
				FROM scans s
				WHERE s.repository_id IN ? AND s.candidate_of_scan_id IS NULL
			) ranked
			WHERE rn = 1
		`, db.ScanRunning, db.ScanQueued, db.ScanPaused, repoIDs).Scan(&scans)
		for i := range scans {
			statusScans[scans[i].RepositoryID] = &scans[i]
		}
	}

	branchesByRepo := map[uint][]string{}
	if len(repoIDs) > 0 {
		// Distinct non-default branches scanned per repo. Ordered by ref so
		// each repo's badges render in a reproducible order.
		type repoRef struct {
			RepositoryID uint
			Ref          string
		}
		var refs []repoRef
		s.DB.Model(&db.Scan{}).
			Select("DISTINCT repository_id, ref").
			Where("repository_id IN ? AND ref != '' AND candidate_of_scan_id IS NULL", repoIDs).
			Order("ref").
			Scan(&refs)
		for _, rr := range refs {
			branchesByRepo[rr.RepositoryID] = append(branchesByRepo[rr.RepositoryID], rr.Ref)
		}
	}

	rows := make([]repoRow, 0, len(repos))
	for _, repo := range repos {
		rows = append(rows, repoRow{
			repoListFields: repo,
			LastScan:       lastScans[repo.ID],
			StatusScan:     statusScans[repo.ID],
			FindingsTotal:  findingCounts[repo.ID],
			Branches:       branchesByRepo[repo.ID],
		})
	}
	languages := distinctLanguages(s.DB)

	data := map[string]any{
		"Rows": rows, "Page": page, "Language": lang, "Sort": sort, "Languages": languages,
		"Q": search, "Origin": origin,
	}
	if isHX(r) {
		s.render(w, r, "repo_list.html", data)
	} else {
		s.render(w, r, "index.html", data)
	}
}

// loadRepoMap batch-loads the repositories referenced by a slice of
// rows and returns a map keyed by repository ID. The repoID accessor
// abstracts over Finding.RepositoryID, Advisory.RepositoryID and any
// other row shape that links back to a repository. Templates render
// per-row repo info by looking up the map.
func loadRepoMap[T any](gdb *gorm.DB, rows []T, repoID func(T) uint) map[uint]db.Repository {
	seen := make(map[uint]bool)
	ids := make([]uint, 0)
	for _, row := range rows {
		id := repoID(row)
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	result := make(map[uint]db.Repository, len(ids))
	if len(ids) == 0 {
		return result
	}
	var repos []db.Repository
	gdb.Where("id IN ?", ids).Find(&repos)
	for _, r := range repos {
		result[r.ID] = r
	}
	return result
}

func findingRepoID(f db.Finding) uint   { return f.RepositoryID }
func advisoryRepoID(a db.Advisory) uint { return a.RepositoryID }

// severityOrder is a SQL CASE expression that ranks db.SeverityLevels
// highest-first with unknown values last, derived from the same slice
// SeverityAtLeast uses so the two never disagree.
var severityOrder = db.SeverityOrderSQL()

// loadByID loads the row whose primary key matches the request's {id}
// path parameter, writing a 404 and returning ok=false when it does
// not exist. It collapses the four-line First-then-NotFound prelude
// that opened most show/edit handlers.
//
//nolint:ireturn // T is a concrete struct at every call site, not an interface
func loadByID[T any](s *Server, w http.ResponseWriter, r *http.Request) (T, bool) {
	var v T
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return v, false
	}
	if err := s.DB.First(&v, id).Error; err != nil {
		http.NotFound(w, r)
		return v, false
	}
	return v, true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// loadRepoFindings returns the open findings for a repo split into two
// slices: deep-dive output and tool-scanner output (zizmor, semgrep, …).
// Findings with no matching scan or an empty skill_name are treated as
// deep-dive so legacy rows don't get lost. The returned scanSkill and
// scanCommit maps are keyed by scan ID; the template reads scanSkill to
// label scanner cards and scanCommit to build forge links for each
// finding's location (each scan can be on a different commit).
// When category is non-empty, only the deep-dive slice is narrowed to the
// View-1400 bucket; scanner findings are returned unfiltered so the Scanners
// tab stays reachable.
func loadRepoFindings(gdb *gorm.DB, repoID uint, category string) repoFindings {
	base := func() *gorm.DB {
		return gdb.Model(&db.Finding{}).
			Where("repository_id = ? AND status NOT IN ?", repoID, db.ClosedFindingLifecycles)
	}

	ddQ := base().Where("scan_id IN (?)", findingsScanIDs(gdb))
	if category != "" {
		ddQ = applyCWECategoryFilter(ddQ, category)
	}
	var rf repoFindings
	ddQ.Count(&rf.DeepDiveTotal)
	ddQ.Order(severityOrder).Order("id desc").Limit(tabRowCap).Find(&rf.DeepDive)
	rf.OpenBySeverity = openSeverityCounts(base().Where("scan_id IN (?)", findingsScanIDs(gdb)))

	scQ := base().Where("scan_id NOT IN (?)", findingsScanIDs(gdb))
	scQ.Count(&rf.ScannersTotal)
	scQ.Order(severityOrder).Order("id desc").Limit(tabRowCap).Find(&rf.Scanners)

	rf.ScanSkill = map[uint]string{}
	rf.ScanCommit = map[uint]string{}
	if len(rf.DeepDive)+len(rf.Scanners) == 0 {
		return rf
	}
	scanIDs := make([]uint, 0, len(rf.DeepDive)+len(rf.Scanners))
	seen := map[uint]bool{}
	for _, f := range append(rf.DeepDive, rf.Scanners...) {
		if !seen[f.ScanID] {
			seen[f.ScanID] = true
			scanIDs = append(scanIDs, f.ScanID)
		}
	}
	// GORM quotes the reserved commit column for the selected backend.
	var rows []db.Scan
	gdb.Select("id", "skill_name", "commit").Where("id IN ?", scanIDs).Find(&rows)
	for _, row := range rows {
		rf.ScanSkill[row.ID] = row.SkillName
		rf.ScanCommit[row.ID] = row.Commit
	}
	return rf
}

// repoFindings carries the two capped finding sets for a repo's tabs plus
// the per-scan lookup maps the template needs to render the producing skill
// name and the location-link commit.
type repoFindings struct {
	DeepDive       []db.Finding
	DeepDiveTotal  int64
	OpenBySeverity []severityCount
	Scanners       []db.Finding
	ScannersTotal  int64
	ScanSkill      map[uint]string
	ScanCommit     map[uint]string
}

type severityCount struct {
	Severity string
	Count    int64
}

// openSeverityCounts tallies q's findings per severity, most severe first.
// The summary reads it rather than the Findings tab slice, which is capped at
// tabRowCap and narrowed by the category filter.
func openSeverityCounts(q *gorm.DB) []severityCount {
	var rows []severityCount
	q.Select("severity, COUNT(*) AS count").Group("severity").Scan(&rows)
	sort.SliceStable(rows, func(i, j int) bool {
		ri, _ := db.SeverityRank(rows[i].Severity)
		rj, _ := db.SeverityRank(rows[j].Severity)
		return ri < rj
	})
	return rows
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// Default to deep-dive findings only; scanner skills (zizmor, semgrep)
	// are noisy enough to drown out the audit list. ?scanners=1 includes
	// them and is exposed as a toggle in the UI.
	scanners := r.URL.Query().Get("scanners") == "1"
	q := s.findingsIndexQuery(r, scanners, true)
	sev := r.URL.Query().Get("severity")
	status := r.URL.Query().Get(statusKey)
	category := r.URL.Query().Get("category")
	owner := r.URL.Query().Get("owner")
	missed := r.URL.Query().Get("missed") == "1"
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	viability := productionViabilityFilter(r.URL.Query().Get("viability"))

	sortCol, dir := splitSort(r.URL.Query().Get("sort"))
	switch sortCol {
	case sortSeverity:
		// severityOrder ranks the most severe LOWEST, so the intuitive default
		// (most severe first, shown as "desc") is ascending on the expression;
		// !wantDesc flips the SQL direction relative to the logical one.
		q = q.Order(orderBySuffix("("+severityOrder+")", !wantDesc(dir, true))).Order("findings.id desc")
	case sortRepository:
		q = q.Joins("JOIN repositories r ON r.id = findings.repository_id").
			Order(orderByExpr("r.name", dir, false)).Order("findings.id desc")
	case "title":
		q = q.Order(orderByExpr("findings.title", dir, false)).Order("findings.id desc")
	case statusKey:
		q = q.Order(orderByExpr("findings.status", dir, false)).Order("findings.id desc")
	case "repo_id":
		q = q.Order(orderByExpr("findings.repository_id", dir, false)).Order("findings.id desc")
	case "cwe":
		q = q.Order(orderByExpr("findings.cwe", dir, false)).Order("findings.id desc")
	case "model":
		q = q.Order(orderByExpr("findings.model", dir, false)).Order("findings.id desc")
	case "scan":
		q = q.Order(orderByExpr("findings.scan_id", dir, true)).Order("findings.id desc")
	default:
		sortCol, dir = defaultSort, ""
		q = q.Order("id desc")
	}
	sort := joinSort(sortCol, dir)

	var total int64
	q.Count(&total)
	page := paginate(r, total)

	var rows []db.Finding
	q.Limit(perPage).Offset((page.N - 1) * perPage).Find(&rows)

	reposByID := loadRepoMap(s.DB, rows, findingRepoID)
	anySubPath := false
	// The model column always renders while model sorting is active:
	// ascending sort puts unattributed rows first, so a page of empty
	// models would otherwise hide the column — and its direction toggle —
	// mid-sort.
	anyModel := sortCol == "model"
	for _, r := range rows {
		if r.SubPath != "" {
			anySubPath = true
		}
		if r.Model != "" {
			anyModel = true
		}
	}
	missedTotal, scannerTotal := s.findingToggleCounts(r, scanners)

	s.render(w, r, "findings.html", map[string]any{
		"Findings": rows, "Page": page, "Severity": sev, "Sort": sort,
		"Category": category, "Categories": CWECategories(), "Uncategorized": UncategorizedCWE,
		"Repos": reposByID, "Q": search, "AnySubPath": anySubPath, "AnyModel": anyModel,
		"Owner": owner, "Missed": missed, "MissedTotal": missedTotal,
		"Scanners": scanners, "ScannerTotal": scannerTotal,
		"Status": status, "Statuses": db.FindingLifecycles,
		"Viability": viability,
	})
}

func (s *Server) findingsIndexQuery(r *http.Request, includeScanners, includeMissed bool) *gorm.DB {
	q := s.DB.Model(&db.Finding{})
	if !includeScanners {
		q = q.Where("scan_id IN (?)", findingsScanIDs(s.DB))
	}
	if sev := r.URL.Query().Get("severity"); sev != "" {
		q = q.Where("severity = ?", sev)
	}
	q = applyFindingStatusFilter(q, r.URL.Query().Get(statusKey))
	if category := r.URL.Query().Get("category"); category != "" {
		q = applyCWECategoryFilter(q, category)
	}
	if owner := r.URL.Query().Get("owner"); owner != "" {
		q = q.Where("repository_id IN (?)",
			s.DB.Model(&db.Repository{}).Select("id").Where("owner = ?", owner))
	}
	if viability := productionViabilityFilter(r.URL.Query().Get("viability")); viability != "" {
		if viability == "unassessed" {
			q = q.Where("production_viability = '' OR production_viability IS NULL")
		} else {
			q = q.Where("production_viability = ?", viability)
		}
	}
	if includeMissed && r.URL.Query().Get("missed") == "1" {
		q = q.Where("missed_count > 0")
	}
	if search := strings.TrimSpace(r.URL.Query().Get("q")); search != "" {
		like := "%" + search + "%"
		q = q.Where("LOWER(title) LIKE LOWER(?) OR LOWER(location) LIKE LOWER(?) OR LOWER(cwe) LIKE LOWER(?) OR LOWER(cve_id) LIKE LOWER(?) OR LOWER(ghsa_id) LIKE LOWER(?) OR LOWER(affected) LIKE LOWER(?)",
			like, like, like, like, like, like)
	}
	return q
}

func (s *Server) findingToggleCounts(r *http.Request, scanners bool) (int64, int64) {
	missedWhere, missedArgs := findingIndexWhereSQL(r, scanners, false)
	missedWhere = append(missedWhere, "missed_count > 0")

	scannerWhere, scannerArgs := findingIndexWhereSQL(r, true, true)
	scannerWhere = append(scannerWhere, scannerScanFilter)

	var counts struct {
		MissedTotal  int64
		ScannerTotal int64
	}
	sql := fmt.Sprintf(
		"SELECT (SELECT COUNT(*) FROM findings WHERE %s) AS missed_total, (SELECT COUNT(*) FROM findings WHERE %s) AS scanner_total",
		strings.Join(missedWhere, " AND "),
		strings.Join(scannerWhere, " AND "),
	)
	args := make([]any, 0, len(missedArgs)+len(scannerArgs))
	args = append(args, missedArgs...)
	args = append(args, scannerArgs...)
	s.DB.Raw(sql, args...).Scan(&counts)
	return counts.MissedTotal, counts.ScannerTotal
}

func findingIndexWhereSQL(r *http.Request, includeScanners, includeMissed bool) ([]string, []any) {
	where := []string{"1 = 1"}
	var args []any
	if !includeScanners {
		where = append(where, nonScannerScanFilter)
	}
	if sev := r.URL.Query().Get("severity"); sev != "" {
		where = append(where, "severity = ?")
		args = append(args, sev)
	}
	switch status := r.URL.Query().Get(statusKey); status {
	case "":
		where = append(where, "status NOT IN ("+db.ClosedFindingLifecycleSQLValues()+")")
	case allStatusValue:
	default:
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if category := r.URL.Query().Get("category"); category != "" {
		catalogued := cwe.CategorizedIDs()
		switch {
		case category == UncategorizedCWE && len(catalogued) == 0:
			where = append(where, "cwe = ''")
		case category == UncategorizedCWE:
			where = append(where, "(cwe = '' OR cwe NOT IN ?)")
			args = append(args, catalogued)
		case len(CWEsInCategory(category)) == 0:
			where = append(where, "1 = 0")
		default:
			where = append(where, "cwe IN ?")
			args = append(args, CWEsInCategory(category))
		}
	}
	if owner := r.URL.Query().Get("owner"); owner != "" {
		where = append(where, "repository_id IN (SELECT id FROM repositories WHERE owner = ?)")
		args = append(args, owner)
	}
	if viability := productionViabilityFilter(r.URL.Query().Get("viability")); viability != "" {
		if viability == "unassessed" {
			where = append(where, "(production_viability = '' OR production_viability IS NULL)")
		} else {
			where = append(where, "production_viability = ?")
			args = append(args, viability)
		}
	}
	if includeMissed && r.URL.Query().Get("missed") == "1" {
		where = append(where, "missed_count > 0")
	}
	if search := strings.TrimSpace(r.URL.Query().Get("q")); search != "" {
		like := "%" + search + "%"
		where = append(where, "(LOWER(title) LIKE LOWER(?) OR LOWER(location) LIKE LOWER(?) OR LOWER(cwe) LIKE LOWER(?) OR LOWER(cve_id) LIKE LOWER(?) OR LOWER(ghsa_id) LIKE LOWER(?) OR LOWER(affected) LIKE LOWER(?))")
		args = append(args, like, like, like, like, like, like)
	}
	return where, args
}

func applyFindingStatusFilter(q *gorm.DB, status string) *gorm.DB {
	switch status {
	case "":
		return q.Where("status NOT IN ?", db.ClosedFindingLifecycles)
	case allStatusValue:
		return q
	default:
		return q.Where("status = ?", status)
	}
}

func productionViabilityFilter(value string) string {
	switch value {
	case db.ProductionViabilityViable, db.ProductionViabilityNonViable,
		db.ProductionViabilitySampleOrTest, db.ProductionViabilityConditionalViable,
		"unassessed":
		return value
	default:
		return ""
	}
}

func (s *Server) depScan(w http.ResponseWriter, r *http.Request) {
	dep, ok := loadByID[db.Dependency](s, w, r)
	if !ok {
		return
	}

	// Order matters: a dependency carrying no PURL was never resolvable, so it
	// keeps the 422 it would have got either way rather than being blamed on
	// the operator's setting.
	if dep.PURL != "" && !s.ecosystemsEnrichment {
		http.Error(w, "cannot resolve "+dep.Name+": "+ecosystemsDisabled, http.StatusServiceUnavailable)
		return
	}
	repoURL := s.resolvePURL(r.Context(), dep.PURL)
	if repoURL == "" {
		http.Error(w, "could not resolve repository URL for "+dep.Name, http.StatusUnprocessableEntity)
		return
	}
	s.addRepoAndScan(w, r, repoURL)
}

// ecosystemsDisabled is what the import paths report when the operator turned
// ecosyste.ms enrichment off: the resolution is the only way to get from a
// PURL to a clone URL, so the action cannot run rather than silently no-op.
const ecosystemsDisabled = "packages.ecosyste.ms enrichment is disabled"

// noPURLError is what an SBOM package with no Package URL records: nothing to
// look up, whether or not enrichment is on.
const noPURLError = "no purl"

// resolvePURLRepo asks packages.ecosyste.ms for the repository_url behind a
// PURL. Returns empty string if the lookup fails or no repo is recorded.
func resolvePURLRepo(ctx context.Context, purl string) string {
	if purl == "" {
		return ""
	}
	return worker.ResolvePURLRepositoryURL(ctx, purl)
}

func (s *Server) dependentScan(w http.ResponseWriter, r *http.Request) {
	dep, ok := loadByID[db.Dependent](s, w, r)
	if !ok {
		return
	}
	if dep.RepositoryURL == "" {
		http.Error(w, "no repository URL for this dependent", http.StatusUnprocessableEntity)
		return
	}
	s.addRepoAndScan(w, r, dep.RepositoryURL)
}

const (
	// defaultSkillName is the skill scrutineer enqueues when a repository is
	// first added. It owns the decision about which other skills to run;
	// editing that skill changes the default pipeline with no Go changes.
	defaultSkillName = "triage"
	// deepDiveSkillName is the skill whose structured report feeds the
	// Summary and Threat Model tabs on the repository page. The Findings tab
	// and the deep-dive finding counts are broader: they also treat
	// advisoryDeepDiveSkillName as curated (see nonScannerScanFilter and
	// findingsScanIDs).
	deepDiveSkillName = "security-deep-dive"
	// advisoryDeepDiveSkillName re-audits a repo's past advisories for fix
	// bypasses, incomplete fixes, and sibling bugs. Its output is curated LLM
	// audit findings like security-deep-dive and vuln-scan, so it joins them in
	// the Findings bucket (findingsBucketSkillSQL) and in isLLMAuditSkill rather
	// than the Scanners tab.
	advisoryDeepDiveSkillName = "advisory-deep-dive"
	// vulnScanSkillName is the LLM-driven high-recall candidate scan. Like
	// security-deep-dive it uses a model to find real vulnerabilities, so its
	// findings belong in the curated Findings bucket alongside the deep-dive
	// audit rather than the Scanners tab full of cheap tool output (#458).
	vulnScanSkillName = "vuln-scan"
	// threatModelSkillName is the skill whose report feeds the Threat Model
	// tab when present; repos that predate it fall back to the boundaries
	// section of the deep-dive report so older scans keep rendering.
	threatModelSkillName = "threat-model"
	reconSkillName       = "recon"
	historySkillName     = "history"
	zizmorSkillName      = "zizmor"
)

// The Findings-bucket filters are vars rather than consts because they splice
// the skill names through db.SQLStringLiteral for defense-in-depth quote
// escaping — a function call, which a Go const initializer cannot contain.
var (
	// aliasedFindingsScanFilter is the Findings-bucket predicate for aggregate
	// queries that join scans as `s`. It uses escaped literals because the
	// maintainer index also embeds it in a correlated ORDER BY subquery, where
	// GORM cannot bind values. The `s.skill_name IS NULL` arm also keeps empty
	// LEFT JOIN groups at zero. Keep this in lockstep with findingsBucketSkillSQL.
	aliasedFindingsScanFilter = "(s.skill_name IN (" + db.SQLStringLiteral(deepDiveSkillName) + ", " + db.SQLStringLiteral(vulnScanSkillName) + ", " + db.SQLStringLiteral(advisoryDeepDiveSkillName) + ") OR s.skill_name = '' OR s.skill_name IS NULL OR s.kind = 'import')"
	// findingsBucketSkillSQL is the single source of truth for which scans'
	// findings populate the curated Findings bucket: the LLM audit skills
	// (security-deep-dive, vuln-scan, advisory-deep-dive), legacy claude jobs
	// with an empty or NULL skill_name, and operator imports (kind='import'). An
	// import is operator-submitted rather than a scanner this instance runs on
	// its own schedule, while a raw scanner export is trimmed to the per-rule
	// and per-result caps before anything is written (capScannerResult). That
	// is why it sits with the audit findings and shows by default rather than
	// behind the Scanners toggle. The skill names are spliced in as literals
	// rather than bound parameters because this fragment is embedded raw into
	// larger SQL (e.g. an Order clause) that can't carry args; each is escaped
	// through db.SQLStringLiteral so a name that ever gained a quote is doubled
	// rather than able to break out (see TestDeepDiveSkillNameSafeForSplicing).
	// Parenthesised so it can be embedded in larger expressions without
	// precedence surprises.
	findingsBucketSkillSQL = "(skill_name IN (" + db.SQLStringLiteral(deepDiveSkillName) + ", " + db.SQLStringLiteral(vulnScanSkillName) + ", " + db.SQLStringLiteral(advisoryDeepDiveSkillName) + ", " + db.SQLStringLiteral(investigateSkillName) + ") OR skill_name = '' OR skill_name IS NULL OR kind = 'import')"
	// nonScannerScanFilter selects findings whose parent scan populates the
	// Findings bucket (findingsBucketSkillSQL) — every finding the UI shows by
	// default. scannerScanFilter is its structural inverse: the cheap tool
	// scanners (semgrep, zizmor) that run as skills and carry the tool name as
	// skill_name. Deriving both from findingsBucketSkillSQL keeps the Findings
	// toggle, the repo Findings tab, and the dedup auto-enqueue agreeing on what
	// "scanner" means without a second copy of the subquery to keep in sync — so
	// vuln-scan findings and imports both count toward the dedup-pass threshold.
	nonScannerScanFilter = "scan_id IN (SELECT id FROM scans WHERE " + findingsBucketSkillSQL + ")"
	scannerScanFilter    = "NOT (" + nonScannerScanFilter + ")"
)

// deepDiveFindingsCountSQL is a correlated subselect that counts curated
// findings for the surrounding repositories row. Used in the repos list
// "findings" sort. Tool-scanner skills are excluded so the ordering matches
// the counts shown in the Findings column. The LLM audit skills
// (security-deep-dive, vuln-scan, advisory-deep-dive), legacy rows, and
// operator imports (kind='import') all count via findingsBucketSkillSQL, so the column agrees
// with the Findings tab. The skill names are spliced into findingsBucketSkillSQL
// as text (this fragment feeds an ORDER BY that can't take a bind parameter);
// both are trusted compile-time constants kept free of SQL metacharacters by
// TestDeepDiveSkillNameSafeForSplicing.
var deepDiveFindingsCountSQL = `SELECT COUNT(*) FROM findings f
	    WHERE f.repository_id = repositories.id
	      AND f.status NOT IN (` + db.ClosedFindingLifecycleSQLValues() + `)
	      AND f.scan_id IN (SELECT id FROM scans WHERE ` + findingsBucketSkillSQL + `)`

// findingsScanIDs returns a GORM subquery selecting scan IDs that belong to
// the curated LLM audits (security-deep-dive, vuln-scan, advisory-deep-dive),
// to legacy/empty skill_name rows, or to an operator import (kind='import') —
// everything in findingsBucketSkillSQL. Use it as a `scan_id IN (?)` filter to
// keep listings consistent with the repo Findings tab.
func findingsScanIDs(gdb *gorm.DB) *gorm.DB {
	return gdb.Model(&db.Scan{}).Select("id").Where(findingsBucketSkillSQL)
}

// isLLMAuditSkill reports whether a finalized scan is one of the curated LLM
// audits (security-deep-dive, vuln-scan, advisory-deep-dive) whose fresh output
// drives the auto-triage funnels (finding-dedup and the revalidate pre-sort).
// Unlike findingsBucketSkillSQL this deliberately excludes legacy empty/NULL
// skill_name rows and imports: those are inert, not a live scan that just
// produced new findings worth triaging.
// llmAuditSkillNames are the curated model-driven audits: the skills whose
// findings are a repository's working set rather than scanner output.
func llmAuditSkillNames() []string {
	return []string{deepDiveSkillName, vulnScanSkillName, advisoryDeepDiveSkillName, investigateSkillName}
}

func isLLMAuditSkill(skillName string) bool {
	return slices.Contains(llmAuditSkillNames(), skillName)
}

func findingSupportsExposure(scan db.Scan) bool {
	return scan.SkillName != zizmorSkillName
}

func (s *Server) addRepoAndScan(w http.ResponseWriter, r *http.Request, repoURL string) {
	input, err := ParseRepoInput(repoURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	repo, _, err := s.createOrTriageRepo(r.Context(), input, "", true, db.RepositoryOriginUser)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
}

func (s *Server) findingStatus(w http.ResponseWriter, r *http.Request) {
	f, ok := loadByID[db.Finding](s, w, r)
	if !ok {
		return
	}
	status := db.FindingLifecycle(r.FormValue(statusKey))
	if status == db.FindingRejected {
		s.rejectFinding(w, r, f.ID)
		return
	}
	if status == db.FindingReady && strings.TrimSpace(f.DisclosureDraft) == "" {
		http.Error(w, "a saved disclosure draft is required before marking ready", http.StatusUnprocessableEntity)
		return
	}
	// Nothing to ask a peer when the finding is already reported: the outreach
	// this gates has happened, and a no-op transition writes nothing, so it
	// would leave the claim it just recorded standing.
	if status == db.FindingReported && f.Status != db.FindingReported && !s.federationClaimGate(w, r, f) {
		return
	}
	switch status {
	case db.FindingNew, db.FindingEnriched, db.FindingTriaged, db.FindingReady,
		db.FindingReported, db.FindingAcknowledged, db.FindingFixed, db.FindingPublished,
		db.FindingRejected, db.FindingDuplicate, db.FindingNotSecurity:
		if err := db.WriteFindingField(s.DB.WithContext(r.Context()), f.ID, statusKey, string(status), db.SourceAnalyst, ""); err != nil {
			if errors.Is(err, db.ErrFindingNonViable) {
				http.Error(w, err.Error(), http.StatusPreconditionFailed)
				return
			}
			http.Error(w, err.Error(), findingWriteErrorStatus(err, http.StatusInternalServerError))
			return
		}
	default:
		http.Error(w, "invalid status", http.StatusUnprocessableEntity)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/findings/%d", f.ID))
}

// findingExploitedInWild handles the analyst form on the finding page
// for marking whether the finding is being exploited in the wild. The
// status is a closed enum (yes / no / empty for unknown); the evidence
// field is free text and may stand alone (an analyst recording context
// without yet committing to yes/no). Both writes go through
// WriteFindingField so the change history records who set them and
// when.
func (s *Server) findingExploitedInWild(w http.ResponseWriter, r *http.Request) {
	f, ok := loadByID[db.Finding](s, w, r)
	if !ok {
		return
	}
	status := strings.TrimSpace(r.FormValue("exploited_in_wild"))
	switch status {
	case "", "yes", "no":
	default:
		http.Error(w, "exploited_in_wild must be yes, no, or empty", http.StatusUnprocessableEntity)
		return
	}
	evidence := strings.TrimSpace(r.FormValue("exploited_in_wild_evidence"))
	gdb := s.DB.WithContext(r.Context())
	if err := db.WriteFindingField(gdb, f.ID, "exploited_in_wild", status, db.SourceAnalyst, ""); err != nil {
		http.Error(w, err.Error(), findingWriteErrorStatus(err, http.StatusInternalServerError))
		return
	}
	if err := db.WriteFindingField(gdb, f.ID, "exploited_in_wild_evidence", evidence, db.SourceAnalyst, ""); err != nil {
		http.Error(w, err.Error(), findingWriteErrorStatus(err, http.StatusInternalServerError))
		return
	}
	s.redirect(w, r, fmt.Sprintf("/findings/%d", f.ID))
}

// verifySkillName is the skill the Verify button on the finding page runs.
const verifySkillName = "verify"

// discloseSkillName is the skill the Draft disclosure button runs.
const discloseSkillName = "disclose"

// publicIssueSkillName is the skill the File public issue button runs.
const publicIssueSkillName = "public-issue"

// reportUpstreamSkillName is the skill that files a finding with the
// maintainer through GitHub's private vulnerability reporting.
const reportUpstreamSkillName = "report-upstream"

// patchSkillName is the skill the Propose patch button runs.
const patchSkillName = "patch"

// reattackSkillName validates one immutable patch attempt with variant inputs.
const reattackSkillName = "reattack"

// mitigateSkillName is the skill the Draft mitigation button runs.
const mitigateSkillName = "mitigate"

const minimizeSkillName = "minimize"

func (s *Server) findingVerify(w http.ResponseWriter, r *http.Request) {
	if !parseVerificationFeedback(w, r) {
		return
	}
	s.runFindingSkill(w, r, verifySkillName, true)
}

func (s *Server) findingCritic(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, criticSkillName, true)
}

func (s *Server) findingDisclose(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, discloseSkillName, true)
}

func (s *Server) findingPublicIssue(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, publicIssueSkillName, false)
}

func (s *Server) findingPatchRun(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, patchSkillName, false)
}

func (s *Server) findingReattackRun(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, reattackSkillName, true)
}

func (s *Server) findingMitigate(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, mitigateSkillName, false)
}

func (s *Server) findingMinimize(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, minimizeSkillName, true)
}

func (s *Server) runFindingSkill(w http.ResponseWriter, r *http.Request, name string, skipOpen bool) {
	if skipOpen {
		// Keep the open-scan check and enqueue atomic with other finding launches.
		s.agentEnqueueMu.Lock()
		defer s.agentEnqueueMu.Unlock()
	}
	f, ok := loadByID[db.Finding](s, w, r)
	if !ok {
		return
	}
	var scan db.Scan
	if err := s.DB.First(&scan, f.ScanID).Error; err != nil {
		http.Error(w, "scan for finding not found", http.StatusInternalServerError)
		return
	}
	var skill db.Skill
	if err := s.DB.Where("name = ? AND active = ?", name, true).First(&skill).Error; err != nil {
		http.Error(w, name+" skill is not installed", http.StatusPreconditionFailed)
		return
	}
	opts, err := s.findingSkillScanOpts(f.ID, name, r.FormValue("model"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusPreconditionFailed)
		return
	}
	if skipOpen {
		if openScan, ok := s.openFindingSkillScanForAttempt(f.ID, name, opts.RemediationAttemptID); ok {
			setFlash(w, Flash{Category: warningKey, Title: name + " already queued or running"})
			s.redirect(w, r, fmt.Sprintf("/scans/%d", openScan.ID))
			return
		}
	}
	opts.FindingID = new(f.ID)
	opts.AuditDisclosure = externalReportingSkill(name)
	if name == verifySkillName {
		opts.VerificationFeedback = r.PostForm.Get("feedback")
	}
	scanID, err := s.enqueueSkillWith(r.Context(), scan.RepositoryID, skill.ID, opts)
	if errors.Is(err, ErrFederationClaimPending) {
		// The claim is now recorded on the finding, so the page shows who to
		// coordinate with and running the skill again goes through.
		setFlash(w, Flash{Category: warningKey, Title: "A federation peer already holds this finding"})
		s.redirect(w, r, fmt.Sprintf("/findings/%d", f.ID))
		return
	}
	if err != nil {
		if errors.Is(err, db.ErrFindingNonViable) {
			http.Error(w, err.Error(), http.StatusPreconditionFailed)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/scans/%d", scanID))
}

func (s *Server) openFindingSkillScan(findingID uint, skillName string) (db.Scan, bool) {
	return s.openFindingSkillScanForAttempt(findingID, skillName, nil)
}

func (s *Server) openFindingSkillScanForAttempt(findingID uint, skillName string, attemptID *uint) (db.Scan, bool) {
	var scan db.Scan
	query := s.DB.
		Where("finding_id = ? AND skill_name = ? AND status IN ?",
			findingID, skillName, []db.ScanStatus{db.ScanQueued, db.ScanRunning})
	if attemptID != nil {
		query = query.Where("remediation_attempt_id = ?", *attemptID)
	}
	err := query.
		Order("status_priority asc, id desc").
		First(&scan).Error
	if err != nil {
		return db.Scan{}, false
	}
	return scan, true
}

// repoVerifyAll is the bulk equivalent of the per-finding Verify button: it
// enqueues the verify skill for every deep-dive finding on the repo that is
// still awaiting verification (status "new"). The ?category= filter is
// honoured so the action scope matches the visible (and badge-counted)
// findings on the tab. Findings that already have a queued or running verify
// scan are skipped, so re-clicking the button doesn't pile up duplicate jobs.
func (s *Server) repoVerifyAll(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}
	var skill db.Skill
	if err := s.DB.Where("name = ? AND active = ?", verifySkillName, true).First(&skill).Error; err != nil {
		setFlash(w, Flash{Category: errorKey, Title: verifySkillName + " skill is not installed"})
		s.redirect(w, r, fmt.Sprintf("/repositories/%d#rt4", repo.ID))
		return
	}

	q := s.DB.Model(&db.Finding{}).
		Where("repository_id = ? AND status = ? AND scan_id IN (?)",
			repo.ID, db.FindingNew, findingsScanIDs(s.DB))
	if category := r.URL.Query().Get("category"); category != "" {
		q = applyCWECategoryFilter(q, category)
	}
	var findings []db.Finding
	q.Select("id").Find(&findings)

	model := r.FormValue("model")
	var queued, skipped, errored int
	for _, f := range findings {
		var inflight int64
		s.DB.Model(&db.Scan{}).
			Where("finding_id = ? AND skill_id = ? AND status IN ?",
				f.ID, skill.ID, []db.ScanStatus{db.ScanQueued, db.ScanRunning}).
			Count(&inflight)
		if inflight > 0 {
			skipped++
			continue
		}
		if _, err := s.enqueueSkillScoped(r.Context(), repo.ID, skill.ID, new(f.ID), model); err != nil {
			errored++
			continue
		}
		queued++
	}
	setFlash(w, verifyAllToast(queued, skipped, errored))
	// Land on the Scans tab so the operator can watch the verify jobs run.
	s.redirect(w, r, fmt.Sprintf("/repositories/%d#rt3", repo.ID))
}

func verifyAllToast(queued, skipped, errored int) Flash {
	if queued == 0 && skipped == 0 && errored == 0 {
		return Flash{Category: successKey, Title: "No findings awaiting verification"}
	}
	parts := []string{fmt.Sprintf("%d queued", queued)}
	if skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d already running", skipped))
	}
	if errored > 0 {
		parts = append(parts, fmt.Sprintf("%d errored", errored))
	}
	cat := successKey
	switch {
	case errored > 0:
		cat = errorKey
	case queued == 0:
		cat = warningKey
	}
	return Flash{Category: cat, Title: "Verify all: " + strings.Join(parts, ", ")}
}

func (s *Server) findingNotes(w http.ResponseWriter, r *http.Request) {
	f, ok := loadByID[db.Finding](s, w, r)
	if !ok {
		return
	}
	if _, err := db.AddFindingNote(s.DB, f.ID, r.FormValue("body"), "analyst"); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/findings/%d#notes", f.ID))
}

func (s *Server) packages(w http.ResponseWriter, r *http.Request) {
	q := s.DB.Model(&db.Package{})
	eco := r.URL.Query().Get("ecosystem")
	if eco != "" {
		q = q.Where("ecosystem = ?", eco)
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	if search != "" {
		like := "%" + search + "%"
		// GORM maps the PURL struct field to the `p_url` column.
		q = q.Where("LOWER(name) LIKE LOWER(?) OR LOWER(p_url) LIKE LOWER(?) OR LOWER(licenses) LIKE LOWER(?)", like, like, like)
	}

	sortCol, dir := splitSort(r.URL.Query().Get("sort"))
	switch sortCol {
	case "name":
		q = q.Order(orderByExpr("name", dir, false))
	case "downloads":
		q = q.Order(orderByExpr("downloads", dir, true))
	case "dependents":
		q = q.Order(orderByExpr("dependent_repos", dir, true))
	case "ecosystem":
		q = q.Order(orderByExpr("ecosystem", dir, false)).Order("name")
	case "registry":
		q = q.Order(orderByExpr("registry_url", dir, false)).Order("name")
	case "latest":
		q = q.Order(orderByExpr("latest_release_at", dir, true)).Order("name")
	default:
		sortCol, dir = "name", ""
		q = q.Order("name")
	}
	sort := joinSort(sortCol, dir)

	var total int64
	q.Count(&total)
	page := paginate(r, total)

	var rows []db.Package
	q.Limit(perPage).Offset((page.N - 1) * perPage).Find(&rows)

	var ecosystems []string
	s.DB.Model(&db.Package{}).Distinct("ecosystem").Order("ecosystem").Pluck("ecosystem", &ecosystems)

	s.render(w, r, "packages.html", map[string]any{
		"Pkgs": rows, "Page": page, "Ecosystem": eco, "Sort": sort, "Ecosystems": ecosystems,
		"Q": search,
	})
}

func (s *Server) packageShow(w http.ResponseWriter, r *http.Request) {
	var p db.Package
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.DB.Preload("Repository").First(&p, id).Error; err != nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"Pkg": p, pageTitleKey: p.Name}
	if p.Metadata != "" {
		data["Meta"] = p.Metadata
	}
	s.render(w, r, "package_show.html", data)
}

func (s *Server) advisoriesList(w http.ResponseWriter, r *http.Request) {
	q := s.DB.Model(&db.Advisory{})
	sev := r.URL.Query().Get("severity")
	if sev != "" {
		q = q.Where("severity = ?", sev)
	}
	search := strings.TrimSpace(r.URL.Query().Get("q"))
	if search != "" {
		like := "%" + search + "%"
		q = q.Where("LOWER(title) LIKE LOWER(?) OR LOWER(packages) LIKE LOWER(?) OR LOWER(classification) LIKE LOWER(?) OR LOWER(uuid) LIKE LOWER(?)",
			like, like, like, like)
	}

	sortCol, dir := splitSort(r.URL.Query().Get("sort"))
	switch sortCol {
	case "newest":
		q = q.Order(orderByExpr("published_at", dir, true)).Order("id desc")
	case sortRepository:
		q = q.Joins("JOIN repositories r ON r.id = advisories.repository_id").
			Order(orderByExpr("r.name", dir, false)).Order("advisories.cvss_score desc")
	case "title":
		q = q.Order(orderByExpr("title", dir, false)).Order("id desc")
	case sortSeverity:
		q = q.Order(orderByExpr("cvss_score", dir, true)).Order("id desc")
	default:
		sortCol, dir = sortSeverity, ""
		q = q.Order("cvss_score desc, id desc")
	}
	sort := joinSort(sortCol, dir)

	var total int64
	q.Count(&total)
	page := paginate(r, total)

	var rows []db.Advisory
	q.Limit(perPage).Offset((page.N - 1) * perPage).Find(&rows)

	reposByID := loadRepoMap(s.DB, rows, advisoryRepoID)
	var severities []string
	s.DB.Model(&db.Advisory{}).Where("severity != ''").Distinct("severity").
		Order("severity").Pluck("severity", &severities)

	s.render(w, r, "advisories.html", map[string]any{
		"Advisories": rows, "Page": page, "Severity": sev, "Sort": sort,
		"Severities": severities, "Repos": reposByID, "Q": search,
		"AuditStatuses": s.latestAdvisoryAuditStatuses(rows),
	})
}

type findingWorkflowData struct {
	db.Finding
	VerifyInFlight     bool
	CriticInFlight     bool
	DiscloseInFlight   bool
	HasDependents      bool
	HasDisclosureDraft bool
	DisclosureBlocked  bool
	Verifications      int
}

// vinceReadiness reports whether the finding page can offer Submit to VINCE
// and, when it cannot, why.
func (s *Server) vinceReadiness(f db.Finding, notes []db.FindingNote) (bool, string) {
	if !s.VINCE.Enabled() {
		return false, "VINCE API key is not configured"
	}
	subsumedBy, err := db.SubsumingParent(s.DB, f, notes)
	if err != nil {
		return false, "could not load finding relations"
	}
	if err := vinceEligibility(f, subsumedBy); err != nil {
		return false, err.Error()
	}
	return true, ""
}

func (s *Server) findingShow(w http.ResponseWriter, r *http.Request) {
	var f db.Finding
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.DB.Preload("Labels").First(&f, id).Error; err != nil {
		http.NotFound(w, r)
		return
	}
	var scan db.Scan
	s.DB.First(&scan, f.ScanID)
	var repo db.Repository
	s.DB.First(&repo, scan.RepositoryID)
	var notes []db.FindingNote
	s.DB.Where("finding_id = ?", f.ID).Order("created_at desc").Find(&notes)
	var comms []db.FindingCommunication
	s.DB.Where("finding_id = ?", f.ID).Order("at desc").Find(&comms)
	var refs []db.FindingReference
	s.DB.Where("finding_id = ?", f.ID).Order("id desc").Find(&refs)
	var history []db.FindingHistory
	var historyTotal int64
	s.DB.Model(&db.FindingHistory{}).Where("finding_id = ?", f.ID).Count(&historyTotal)
	s.DB.Where("finding_id = ?", f.ID).Order("created_at desc").
		Limit(historyRowCap).Find(&history)
	reviews, _ := db.ListFindingReviews(s.DB, f.ID)
	latestRevalidate := db.LatestRevalidateVerdict(s.DB, f.ID)
	verifications, err := loadFindingVerificationViews(s.DB, f.ID)
	if err != nil {
		s.Log.Warn("load finding verifications", "finding", f.ID, "err", err)
	}
	attackPaths, err := loadFindingAttackPathViews(s.DB, f.ID)
	if err != nil {
		s.Log.Warn("load finding attack paths", "finding", f.ID, "err", err)
	}
	observations := s.findingObservations(f.ID)
	remediationAttempts, err := loadRemediationAttemptViews(s.DB, f.ID)
	if err != nil {
		s.Log.Warn("load remediation attempts", "finding", f.ID, "err", err)
	}
	var labels []db.FindingLabel
	s.DB.Order("name").Find(&labels)
	selected := make(map[string]bool, len(f.Labels))
	for _, l := range f.Labels {
		selected[l.Name] = true
	}
	_, verifyInFlight := s.openFindingSkillScan(f.ID, verifySkillName)
	_, criticInFlight := s.openFindingSkillScan(f.ID, criticSkillName)
	_, discloseInFlight := s.openFindingSkillScan(f.ID, discloseSkillName)
	var currentRemediationAttemptID *uint
	if len(remediationAttempts) > 0 {
		currentRemediationAttemptID = new(remediationAttempts[0].ID)
	}
	_, reattackInFlight := s.openFindingSkillScanForAttempt(f.ID, reattackSkillName, currentRemediationAttemptID)
	hasDependents, err := repoHasDependents(s.DB, scan.RepositoryID)
	if err != nil {
		s.Log.Warn("count dependents", "repo", scan.RepositoryID, "err", err)
	}

	type exposureRow struct {
		Dep    db.Dependent
		Status string
		Justif string
		Why    string
		At     time.Time
	}
	var fdRows []db.FindingDependent
	s.DB.Where("finding_id = ?", f.ID).Find(&fdRows)
	exposures := make([]exposureRow, 0, len(fdRows))
	dependentsByID := make(map[uint]db.Dependent)
	if len(fdRows) > 0 {
		depIDs := make([]uint, len(fdRows))
		for i, r := range fdRows {
			depIDs[i] = r.DependentID
		}
		var depRows []db.Dependent
		s.DB.Where("id IN ?", depIDs).Find(&depRows)
		dependentsByID = make(map[uint]db.Dependent, len(depRows))
		for _, d := range depRows {
			dependentsByID[d.ID] = d
		}
		for _, r := range fdRows {
			exposures = append(exposures, exposureRow{
				Dep:    dependentsByID[r.DependentID],
				Status: r.Status,
				Justif: r.Justification,
				Why:    r.Rationale,
				At:     r.UpdatedAt,
			})
		}
	}

	data := map[string]any{
		pageTitleKey:          f.Title + " · " + repo.Name,
		"F":                   f,
		"HasDisclosureDraft":  strings.TrimSpace(f.DisclosureDraft) != "",
		"Scan":                scan,
		"Repo":                repo,
		"Notes":               notes,
		"Communications":      comms,
		"References":          refs,
		"History":             history,
		"HistoryTotal":        historyTotal,
		"Reviews":             reviews,
		"Verifications":       verifications,
		"AttackPaths":         attackPaths,
		"Observations":        observations,
		"RemediationAttempts": remediationAttempts,
		"ReattackInFlight":    reattackInFlight,
		"LatestRevalidate":    latestRevalidate,
		"AllLabels":           labels,
		"Selected":            selected,
		"Workflow": findingWorkflowData{
			Finding:            f,
			VerifyInFlight:     verifyInFlight,
			CriticInFlight:     criticInFlight,
			DiscloseInFlight:   discloseInFlight,
			HasDependents:      hasDependents,
			HasDisclosureDraft: strings.TrimSpace(f.DisclosureDraft) != "",
			DisclosureBlocked:  db.FindingDisclosureBlocked(f),
			Verifications:      len(verifications),
		},
		"Exposures":     exposures,
		"HasDependents": hasDependents,
		"ShowExposure":  findingSupportsExposure(scan) && hasDependents,
	}
	if len(verifications) > 0 {
		data["LatestVerification"] = verifications[0]
	}
	if len(attackPaths) > 0 {
		data["LatestAttackPath"] = attackPaths[0]
	}
	if len(remediationAttempts) > 0 {
		data["CurrentRemediation"] = remediationAttempts[0]
	}
	data["VINCEReady"], data["VINCEReason"] = s.vinceReadiness(f, notes)
	akritesLink := s.Akrites.Enabled()
	if !akritesLink {
		var submissions int64
		s.DB.Model(&db.DisclosureSubmission{}).Where("finding_id = ? AND channel = ?", f.ID, db.DisclosureChannelAkrites).Count(&submissions)
		akritesLink = submissions > 0
	}
	data["AkritesLink"] = akritesLink
	if id, c, ok := LookupCWE(f.CWE); ok {
		data["CWE"] = map[string]any{"ID": id, "Name": c.Name, "Description": c.Description}
	}
	if guide, err := loadFindingMigrationGuide(s.DB, repo, fdRows, dependentsByID); err != nil {
		s.Log.Warn("load finding migration guide", "finding", f.ID, "err", err)
	} else if guide != nil {
		data["MigrationGuide"] = guide
	}
	if patchScan, patchRep, _ := s.latestPatchScan(f.ID); patchRep != nil {
		data["PatchScan"] = patchScan
		data["Patch"] = patchRep
	}
	if convs, err := db.ConversationsFor(s.DB, repo.ID, &f.ID); err != nil {
		s.Log.Warn("load finding conversations", "finding", f.ID, "err", err)
	} else {
		data["Conversations"] = convs
	}
	s.render(w, r, "finding_show.html", data)
}

func (s *Server) repoCreate(w http.ResponseWriter, r *http.Request) {
	input, err := ParseRepoInput(r.FormValue("url"))
	if err != nil {
		s.repoCreateError(w, r, "Invalid repository URL", err, http.StatusUnprocessableEntity)
		return
	}
	// The explicit branch field is the operator's clear choice, so it wins
	// over any /tree/<branch> already embedded in the pasted URL.
	if ref := strings.TrimSpace(r.FormValue("ref")); ref != "" {
		input.Branch = ref
	}
	repo, _, err := s.createOrTriageRepo(r.Context(), input, r.FormValue("model"), true, db.RepositoryOriginUser)
	if err != nil {
		s.repoCreateError(w, r, "Couldn't add repository", err, http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
}

// repoCreateError renders feedback for a failed Add Repository submission.
// htmx clients get an inline alert inside the dialog (a toast would render
// behind the modal's top layer); plain form posts fall back to a basic
// error page.
func (s *Server) repoCreateError(w http.ResponseWriter, r *http.Request, title string, err error, status int) {
	s.repoFormError(w, r, "add-repo-alert-oob", title, err, status)
}

// repoFormError renders an inline error for a failed add-repo-style
// submission. For htmx requests it swaps the named OOB alert template (each
// dialog has its own alert div, so the error lands in the visible one); plain
// posts get a plain-text error at the given status.
func (s *Server) repoFormError(w http.ResponseWriter, r *http.Request, alertTmpl, title string, err error, status int) {
	if !isHX(r) {
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if execErr := s.tmpl.ExecuteTemplate(w, alertTmpl, Flash{
		Title:       title,
		Description: err.Error(),
	}); execErr != nil {
		s.Log.Error("render "+alertTmpl, "err", execErr)
	}
}

// repoNew is the no-javascript fallback for the Add Repository dialog.
func (s *Server) repoNew(w http.ResponseWriter, r *http.Request) {
	bulk, org := r.FormValue("bulk") != "", r.FormValue("org") != ""
	// The template shows the org form ahead of the bulk one, so the title
	// follows the same precedence.
	title := "Add repository"
	switch {
	case org:
		title = "Import a GitHub organization"
	case bulk:
		title = "Bulk import repositories"
	}
	s.render(w, r, "repo_new.html", map[string]any{
		"Bulk":       bulk,
		"Org":        org,
		pageTitleKey: title,
	})
}

// branchListTimeout caps the remote ls-remote so a slow or unreachable host
// cannot hang the add-repo form's branch picker.
const branchListTimeout = 8 * time.Second

// repoBranches feeds the add-repo form's branch picker a <datalist> of the
// remote's branch names. Best-effort: a local, non-https, invalid, or
// unreachable URL yields an empty list (the field stays free-text) and the
// request never 500s or blocks the form.
func (s *Server) repoBranches(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var branches []string
	if input, err := ParseRepoInput(r.URL.Query().Get("url")); err == nil && !input.Local {
		ctx, cancel := context.WithTimeout(r.Context(), branchListTimeout)
		defer cancel()
		branches, _ = s.listBranches(ctx, input.CloneURL)
	}
	if err := s.tmpl.ExecuteTemplate(w, "branch-options", branches); err != nil {
		s.Log.Error("render branch-options", "err", err)
	}
}

// repoBulkCreate accepts a newline-separated list of repository URLs,
// creates missing repositories, and optionally rescans existing ones.
// Duplicates and unparseable lines are reported in a toast;
// partial success is the expected case for a pasted list.
func (s *Server) repoBulkCreate(w http.ResponseWriter, r *http.Request) {
	raw := r.FormValue("urls")
	lines := strings.Split(raw, "\n")
	rescan := r.FormValue("rescan_existing") == "1"
	seen := make(map[RepoInput]bool)
	var created, queued, skipped int
	var invalid []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		input, err := ParseRepoInput(line)
		if err == nil {
			input.SubPath, err = worker.CleanSubPath(input.SubPath)
		}
		if err != nil {
			invalid = append(invalid, line)
			continue
		}
		if seen[input] {
			skipped++
			continue
		}
		isNew, scanQueued, err := s.bulkImportRepo(r.Context(), input, r.FormValue("model"), rescan)
		if err != nil {
			invalid = append(invalid, line)
			continue
		}
		seen[input] = true
		switch {
		case isNew:
			created++
		case scanQueued:
			queued++
		default:
			skipped++
		}
	}
	if created == 0 && queued == 0 && skipped == 0 && len(invalid) == 0 {
		http.Error(w, "no URLs supplied", http.StatusUnprocessableEntity)
		return
	}
	setFlash(w, Flash{
		Category:    bulkToastCategory(created, queued, invalid),
		Title:       bulkToastTitle(created, queued, skipped, len(invalid)),
		Description: bulkToastDescription(invalid),
	})
	s.redirect(w, r, "/")
}

// createOrTriageRepo creates the Repository row through createRepoRow, then
// enqueues the default skill when triage is true and the row is new or is a
// scanless dependency it just promoted. isNew reports whether the repo was
// actually created (so callers can distinguish "queued" from "already present").
func (s *Server) createOrTriageRepo(ctx context.Context, input RepoInput, model string, triage bool, origin string) (db.Repository, bool, error) {
	repo, isNew, promoted, err := s.createRepoRow(ctx, &input, origin)
	if err != nil || !triage {
		return repo, isNew, err
	}
	if !isNew && input.Branch == "" && input.SubPath == "" && !s.promotedWithoutScans(repo, promoted) {
		return repo, false, nil
	}
	_, err = s.enqueueDefaultTriage(ctx, repo, input, model, false)
	return repo, isNew, err
}

// promotedWithoutScans reports a dependency promoted by hand that has never
// been scanned, so it needs triage like a new repo.
func (s *Server) promotedWithoutScans(repo db.Repository, promoted bool) bool {
	if !promoted {
		return false
	}
	var n int64
	if err := s.DB.Model(&db.Scan{}).Where("repository_id = ?", repo.ID).Count(&n).Error; err != nil {
		s.Log.Warn("count scans for promoted repo", "repo", repo.ID, "err", err)
		return false
	}
	return n == 0
}

// createRepoRow cleans input.SubPath in place so the caller's triage scan uses
// the same sub-path as the stored subproject.
func (s *Server) createRepoRow(ctx context.Context, input *RepoInput, origin string) (repo db.Repository, isNew, promoted bool, err error) {
	if input.Local {
		path := strings.TrimPrefix(input.CloneURL, LocalScheme)
		info, err := os.Stat(path)
		if err != nil {
			return db.Repository{}, false, false, fmt.Errorf("local path %s: %w", path, err)
		}
		if !info.IsDir() {
			return db.Repository{}, false, false, fmt.Errorf("local path %s is not a directory", path)
		}
	}
	// Reject a traversal attempt in a submitted sub-path (repo#../x) before it
	// is stored on a Subproject or a scan, and normalise it so equivalent forms
	// dedupe.
	cleanedSub, err := worker.CleanSubPath(input.SubPath)
	if err != nil {
		return db.Repository{}, false, false, err
	}
	input.SubPath = cleanedSub
	// Owner, FullName, and HTMLURL seed from ParseRepoInput so the orgs
	// view groups newly added repos and finding-location links work before
	// the metadata job has run; the metadata job later overwrites them
	// with the canonical forge values.
	repo = db.Repository{
		URL:     input.CloneURL,
		Name:    input.Name,
		Owner:   input.Owner,
		HTMLURL: DefaultHTMLURL(input.CloneURL),
		Origin:  origin,
	}
	if input.Owner != "" {
		repo.FullName = input.Owner + "/" + input.Name
	}
	isNew, promoted, err = s.createRepositoryWithAudit(ctx, &repo)
	if err != nil {
		return repo, false, false, err
	}
	// Eagerly warm the ecosyste.ms cache for a freshly added remote repo, in
	// parallel with the triage enqueue below. Local repos have no
	// upstream entry; the goroutine is best-effort and detached from ctx.
	if isNew && !repo.IsLocal() && s.prefetchEcosystems != nil {
		s.prefetchEcosystems(repo.ID)
	}
	// A repo#sub/dir (or /tree/<branch>/<path>) submission names a specific
	// sub-package. Record it as a first-class Subproject now so it is navigable
	// immediately, without waiting for the subprojects skill to rediscover it;
	// the skill's later upsert (keyed on repo+path) adopts and enriches this
	// row rather than duplicating it.
	if input.SubPath != "" {
		if err := db.EnsureSubproject(s.DB, repo.ID, input.SubPath); err != nil {
			s.Log.Warn("ensure submitted subproject", "repo", repo.ID, "path", input.SubPath, "err", err)
		}
	}
	return repo, isNew, promoted, nil
}

func (s *Server) enqueueDefaultTriage(ctx context.Context, repo db.Repository, input RepoInput, model string, skipOpen bool) (bool, error) {
	var skill db.Skill
	if err := s.DB.Where("name = ? AND active = ?", defaultSkillName, true).First(&skill).Error; err != nil {
		s.Log.Warn("default skill not found, repo added with no scans", "skill", defaultSkillName)
		return false, nil
	}
	if repo.IsLocal() && skill.RequiresRemote {
		s.Log.Info("default skill requires remote, skipping for local repo", "skill", skill.Name, "repo", repo.URL)
		return false, nil
	}
	if skipOpen {
		s.agentEnqueueMu.Lock()
		defer s.agentEnqueueMu.Unlock()
		var open db.Scan
		result := s.DB.WithContext(ctx).Select("id").
			Where("repository_id = ? AND skill_id = ? AND finding_id IS NULL", repo.ID, skill.ID).
			Where("COALESCE(ref, '') = ? AND COALESCE(sub_path, '') = ?", input.Branch, input.SubPath).
			Where("status IN ?", inFlightScanStatuses()).Limit(1).Find(&open)
		if result.Error != nil {
			return false, result.Error
		}
		if result.RowsAffected > 0 {
			return false, nil
		}
	}
	if _, err := s.enqueueSkillWith(ctx, repo.ID, skill.ID, ScanOpts{
		Model:   model,
		SubPath: input.SubPath,
		Ref:     input.Branch,
	}); err != nil {
		return false, err
	}
	return true, nil
}

func bulkToastCategory(created, queued int, invalid []string) string {
	if created+queued > 0 && len(invalid) == 0 {
		return successKey
	}
	if created+queued == 0 && len(invalid) > 0 {
		return errorKey
	}
	return warningKey
}

func bulkToastTitle(created, queued, skipped, invalid int) string {
	parts := []string{fmt.Sprintf("%d added", created)}
	if queued > 0 {
		parts = append(parts, fmt.Sprintf("%d scan(s) queued", queued))
	}
	if skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d already present", skipped))
	}
	if invalid > 0 {
		parts = append(parts, fmt.Sprintf("%d invalid", invalid))
	}
	return strings.Join(parts, ", ")
}

func bulkToastDescription(invalid []string) string {
	if len(invalid) == 0 {
		return ""
	}
	const maxShow = 3
	if len(invalid) <= maxShow {
		return "Rejected: " + strings.Join(invalid, ", ")
	}
	return fmt.Sprintf("Rejected: %s, and %d more", strings.Join(invalid[:maxShow], ", "), len(invalid)-maxShow)
}

// repoScanActionCounts returns the number of cancellable (running/queued) and
// resumable (paused) scans on a repo, driving the "Cancel all" and "Resume all"
// bulk buttons on the Scans tab.
func (s *Server) repoScanActionCounts(repoID uint) (active, paused int64) {
	s.DB.Model(&db.Scan{}).Where("repository_id = ? AND status IN ?",
		repoID, []db.ScanStatus{db.ScanRunning, db.ScanQueued}).Count(&active)
	s.DB.Model(&db.Scan{}).Where("repository_id = ? AND status = ?",
		repoID, db.ScanPaused).Count(&paused)
	return active, paused
}

// repoScansFragment re-renders just the Scans tab's table, which the tab's SSE
// listener requests when a scan on this repository changes. It deliberately
// skips loadRepoShowView: that pulls findings, dependencies, the inventory, the
// threat model and more, none of which this table reads.
func (s *Server) repoScansFragment(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}
	// Only htmx has any use for a layout-less table. Sending anyone else to the
	// tab itself also keeps a stray visit from popping the flash cookie into a
	// fragment that has no #toaster to show it in.
	if !isHX(r) {
		http.Redirect(w, r, fmt.Sprintf("/repositories/%d#rt3", repo.ID), http.StatusSeeOther)
		return
	}
	scans := loadRepoLatestScanRows(s.DB, repo.ID)
	active, paused := s.repoScanActionCounts(repo.ID)
	s.render(w, r, "repo_scans.html", map[string]any{
		"Repo": repo, "Scans": scans,
		"ActiveScans": int(active), "PausedScans": int(paused),
		"FailedScans": countFailedScans(scans),
	})
}

func (s *Server) repoShow(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}
	scans := loadRepoLatestScans(s.DB, repo.ID)
	latest, tmScan := s.repoPrimaryScans(scans)
	view := s.loadRepoShowView(repo, scans, latest, tmScan, r.URL.Query())
	data := view.renderData()
	data[pageTitleKey] = repo.Name
	data["EcosystemsRefresh"] = s.ecosystemsEnrichment && s.prefetchEcosystems != nil && !repo.IsLocal()
	if convs, err := db.ConversationsFor(s.DB, repo.ID, nil); err != nil {
		s.Log.Warn("load repo conversations", "repo", repo.ID, "err", err)
	} else {
		data["Conversations"] = convs
	}
	s.render(w, r, "repo_show.html", data)
}

type repoShowView struct {
	Repo             db.Repository
	Scans            []db.Scan
	Latest           *db.Scan
	Findings         repoFindings
	Expected         repoExpectedView
	Dependencies     repoDependencyView
	Inventory        repoInventoryView
	Subprojects      repoSubprojectView
	Maintainers      []db.Maintainer
	Compliance       []db.ComplianceControl
	Alternatives     []db.PackageAlternative
	ShowAlternatives bool
	IgnoredPaths     []string
	HealthSummary    string
	Skills           []db.Skill
	Workbench        Workbench
	ThreatModel      map[string]any
	Category         string
	TMCommit         string
	NewFindingCount  int
	FailedScans      int
	ActiveScans      int
	PausedScans      int
	TotalCost        float64
	// GlobalScanSchedule is the settings-level default schedule, shown on
	// the repo page so "inherit" spells out what it inherits.
	GlobalScanSchedule string
	// ScanEgressPolicies feeds the Run skill form's egress policy picker.
	ScanEgressPolicies []string
}

func (s *Server) loadRepoShowView(
	repo db.Repository,
	scans []db.Scan,
	latest, tmScan *db.Scan,
	query url.Values,
) repoShowView {
	category := query.Get("category")
	findings := loadRepoFindings(s.DB, repo.ID, category)
	deps := s.loadRepoDependencyView(repo.ID, query.Get("deps") == "all")
	inventory := s.loadRepoInventoryView(repo.ID, deps.Groups)
	maintainers := s.repoMaintainers(repo.ID)
	var compliance []db.ComplianceControl
	s.DB.Where("repository_id = ?", repo.ID).Order("level, control_id").Find(&compliance)
	evidenceComplete, err := db.RepositoryHealthEvidenceComplete(s.DB, repo.ID)
	if err != nil {
		s.Log.Error("repository health evidence", "repo", repo.ID, "err", err)
	}
	health := db.AssessRepositoryHealth(repo, inventory.Packages, maintainers, evidenceComplete, time.Now())
	alternatives, err := loadPackageAlternatives(s.DB, repo.ID)
	if err != nil {
		s.Log.Error("load package alternatives", "repo", repo.ID, "err", err)
	}
	ignoredPaths := repoIgnoredPaths(repo)
	// activeScans drives both the delete-confirm warning (a running scan keeps
	// writing into the repo's clone/workspace until it returns) and the "Cancel
	// all" button; pausedScans drives "Resume all". Both are counted over every
	// scan, not the latest-per-skill set.
	activeScans, pausedScans := s.repoScanActionCounts(repo.ID)
	globalSchedule, _ := db.GetSetting(s.DB, db.SettingScanSchedule)
	return repoShowView{
		Repo:               repo,
		Scans:              scans,
		Latest:             latest,
		Findings:           findings,
		Expected:           loadRepoExpectedView(s.DB, repo.ID, latest, findings),
		Dependencies:       deps,
		Inventory:          inventory,
		Subprojects:        s.loadRepoSubprojectView(repo.ID),
		Maintainers:        maintainers,
		Compliance:         compliance,
		Alternatives:       alternatives,
		ShowAlternatives:   showPackageAlternatives(repo, alternatives),
		IgnoredPaths:       ignoredPaths,
		HealthSummary:      health.Summary,
		Skills:             s.activeRepoSkills(),
		Workbench:          loadWorkbench(s.DB, &repo, workbenchSeed(tmScan)),
		ThreatModel:        scanThreatModelReport(tmScan),
		Category:           category,
		TMCommit:           scanCommit(tmScan),
		NewFindingCount:    int(repoNewFindingsCount(s.DB, repo.ID, category)),
		FailedScans:        countFailedScans(scans),
		ActiveScans:        int(activeScans),
		PausedScans:        int(pausedScans),
		TotalCost:          repoTotalCost(s.DB, repo.ID),
		GlobalScanSchedule: globalSchedule,
		ScanEgressPolicies: s.ScanEgressPolicies,
	}
}

func (v repoShowView) renderData() map[string]any {
	return map[string]any{
		"Repo":                  v.Repo,
		"Scans":                 v.Scans,
		"Latest":                v.Latest,
		"Findings":              v.Findings.DeepDive,
		"FindingsTotal":         v.Findings.DeepDiveTotal,
		"OpenBySeverity":        v.Findings.OpenBySeverity,
		"ScannerFindings":       v.Findings.Scanners,
		"ScannerFindingsTotal":  v.Findings.ScannersTotal,
		"ScanSkill":             v.Findings.ScanSkill,
		"ScanCommit":            v.Findings.ScanCommit,
		"ExpectedFindings":      v.Expected.Matches.Expected,
		"ExpectedMatched":       v.Expected.Matches.MatchedTotal,
		"ExpectedFindingStatus": v.Expected.FindingStatus,
		"NewFindingCount":       v.NewFindingCount,
		"FailedScans":           v.FailedScans,
		"ActiveScans":           v.ActiveScans,
		"PausedScans":           v.PausedScans,
		"TotalCost":             v.TotalCost,
		"HealthSummary":         v.HealthSummary,
		// Cached on the row, refreshed by the worker after each scan (#126).
		"DiskBytes":          v.Repo.DiskBytes,
		"TMCommit":           v.TMCommit,
		"DepsCommit":         v.Dependencies.Commit,
		"Deps":               v.Dependencies.Groups,
		"DepsTotal":          v.Dependencies.Total,
		"Pkgs":               v.Inventory.Packages,
		"Dependents":         v.Inventory.Dependents,
		"DependentsTotal":    v.Inventory.DependentsTotal,
		"Advisories":         v.Inventory.Advisories,
		"AdvisoriesTotal":    v.Inventory.AdvisoriesTotal,
		"AdvisoryAudits":     v.Inventory.AdvisoryAudits,
		"Maintainers":        v.Maintainers,
		"Compliance":         v.Compliance,
		"Alternatives":       v.Alternatives,
		"ShowAlternatives":   v.ShowAlternatives,
		"IgnoredPaths":       v.IgnoredPaths,
		"ThreatModel":        v.ThreatModel,
		"KnownURLs":          v.Inventory.KnownURLs,
		"KnownPURLs":         v.Inventory.KnownPURLs,
		"ShowAllDeps":        v.Dependencies.ShowAll,
		"HiddenDeps":         v.Dependencies.Hidden,
		"Skills":             v.Skills,
		"Subprojects":        v.Subprojects.Rows,
		"SubScanCount":       v.Subprojects.ScanCount,
		"Workbench":          v.Workbench,
		"Category":           v.Category,
		"Categories":         CWECategories(),
		"Uncategorized":      UncategorizedCWE,
		"TabRowCap":          int64(tabRowCap),
		"GlobalScanSchedule": v.GlobalScanSchedule,
		"ScanEgressPolicies": v.ScanEgressPolicies,
	}
}

func scanThreatModelReport(scan *db.Scan) map[string]any {
	if scan == nil {
		return nil
	}
	var report map[string]any
	_ = json.Unmarshal([]byte(scan.Report), &report)
	return report
}

func scanCommit(scan *db.Scan) string {
	if scan == nil {
		return ""
	}
	return scan.Commit
}

func repoTotalCost(gdb *gorm.DB, repoID uint) float64 {
	var total float64
	gdb.Model(&db.Scan{}).Where("repository_id = ?", repoID).
		Select("COALESCE(SUM(cost_usd), 0)").Scan(&total)
	return total
}

func (s *Server) repoMaintainers(repoID uint) []db.Maintainer {
	maintainers, err := db.RepositoryMaintainers(s.DB, repoID)
	if err != nil {
		s.Log.Error("load repository maintainers", "repo", repoID, "err", err)
	}
	return maintainers
}

func (s *Server) activeRepoSkills() []db.Skill {
	var skills []db.Skill
	s.DB.Where("active = ?", true).Order("name").Find(&skills)
	return skills
}

func loadRepoLatestScans(gdb *gorm.DB, repoID uint) []db.Scan {
	return loadRepoLatestScansSelect(gdb, repoID, "s.*")
}

// scanRowColumns is everything the Scans table renders — every field scan-row
// and scan-actions read — and none of the large text columns (log, report,
// prompt) they don't. TestRepoScansFragment_rowMatchesTheFullPage fails if this
// projection ever falls behind the template.
const scanRowColumns = `s.id, s.repository_id, s.skill_id, s.skill_name, s.kind, s.ref,
	s.sub_path, s.focus_area, s.scan_group, s.rescan_mode, s.status, s.max_turns_hit, s.cost_capped, s.refusal_audit_warning,
	s.findings_count, s.model, s.cost_usd, s.input_tokens, s.output_tokens, s.cache_read_tokens,
	s.cache_write_tokens, s."commit", s.started_at, s.finished_at`

// loadRepoLatestScanRows is loadRepoLatestScans projected down to what the Scans
// table renders. The repo page itself still needs whole rows (repoPrimaryScans
// reads Report to pick the deep-dive and threat-model scans), but the table
// re-renders on every scan-status event, and pulling each scan's full log and
// report per refresh is megabytes of text nothing on screen reads.
func loadRepoLatestScanRows(gdb *gorm.DB, repoID uint) []db.Scan {
	return loadRepoLatestScansSelect(gdb, repoID, scanRowColumns)
}

func loadRepoLatestScansSelect(gdb *gorm.DB, repoID uint, columns string) []db.Scan {
	var scans []db.Scan
	// Show the latest attempt per skill, sub-path and focus area. Separate
	// areas in a batch are independent jobs, not retries of one another.
	gdb.Raw(`
		SELECT `+columns+` FROM scans s
		JOIN (
			SELECT COALESCE(skill_name, '') AS sn, COALESCE(sub_path, '') AS sp,
			       COALESCE(focus_area, '') AS fa, MAX(id) AS max_id
			FROM scans WHERE repository_id = ? AND candidate_of_scan_id IS NULL
			GROUP BY sn, sp, fa
		) latest ON latest.max_id = s.id
		ORDER BY s.id DESC
	`, repoID).Scan(&scans)
	return scans
}

func (s *Server) repoPrimaryScans(scans []db.Scan) (latest, threatModel *db.Scan) {
	// The security-deep-dive skill owns the structured audit report; the
	// Summary and Findings tabs render from its scans. The Threat Model tab
	// renders the threat-model skill's report when one exists, falling back
	// to the deep-dive report's boundaries/inventory section so repositories
	// scanned before the threat-model skill landed keep their tab content.
	var fallback *db.Scan
	for i := range scans {
		sc := &scans[i]
		switch sc.SkillName {
		case deepDiveSkillName:
			if latest == nil {
				latest = sc
				s.DB.Where("scan_id = ?", latest.ID).Find(&latest.Findings)
			}
			if fallback == nil && sc.Status == db.ScanDone && sc.Report != "" {
				fallback = sc
			}
		case threatModelSkillName:
			if threatModel == nil && sc.Status == db.ScanDone && sc.Report != "" {
				threatModel = sc
			}
		}
		if latest != nil && threatModel != nil && fallback != nil {
			break
		}
	}
	if threatModel == nil {
		threatModel = fallback
	}
	return latest, threatModel
}

func repoNewFindingsCount(gdb *gorm.DB, repoID uint, category string) int64 {
	// Count deep-dive findings still awaiting verification, scoped to the
	// same category filter as the visible list. Drives the "Verify all new"
	// button on the Findings tab; the bulk handler acts on this exact set.
	q := gdb.Model(&db.Finding{}).
		Where("repository_id = ? AND status = ? AND scan_id IN (?)",
			repoID, db.FindingNew, findingsScanIDs(gdb))
	if category != "" {
		q = applyCWECategoryFilter(q, category)
	}
	var total int64
	q.Count(&total)
	return total
}

type repoDependencyView struct {
	Groups  []DepGroup
	Total   int64
	Hidden  int64
	ShowAll bool
	Commit  string
}

func (s *Server) loadRepoDependencyView(repoID uint, showAll bool) repoDependencyView {
	// Apply the runtime-only filter in SQL before capping, so the first N
	// rows on the default tab are runtime deps, not whatever sorts first
	// by name. hiddenDeps and depsTotal both describe the same set the tab
	// is rendering.
	hiddenTypes := []string{db.DependencyDev, db.DependencyTest, db.DependencyBuild}
	var hidden int64
	s.DB.Model(&db.Dependency{}).
		Where("repository_id = ? AND dependency_type IN ?", repoID, hiddenTypes).
		Count(&hidden)
	q := s.DB.Model(&db.Dependency{}).Where("repository_id = ?", repoID)
	if !showAll {
		q = q.Where("dependency_type NOT IN ?", hiddenTypes)
	}
	var total int64
	q.Count(&total)
	var rawDeps []db.Dependency
	q.Order("ecosystem, name, manifest_kind desc").Limit(tabRowCap).Find(&rawDeps)
	groups := groupDeps(rawDeps)
	commit := ""
	if len(groups) > 0 {
		commit = s.latestDepsCommit(repoID)
	}
	return repoDependencyView{Groups: groups, Total: total, Hidden: hidden, ShowAll: showAll, Commit: commit}
}

type repoInventoryView struct {
	Packages        []db.Package
	Dependents      []db.Dependent
	DependentsTotal int64
	Advisories      []db.Advisory
	AdvisoriesTotal int64
	AdvisoryAudits  map[uint]string
	KnownPURLs      map[string]uint
	KnownURLs       map[string]uint
}

func (s *Server) loadRepoInventoryView(repoID uint, deps []DepGroup) repoInventoryView {
	var inv repoInventoryView
	s.DB.Where("repository_id = ?", repoID).Order("dependent_repos desc, downloads desc").Find(&inv.Packages)
	s.DB.Model(&db.Dependent{}).Where("repository_id = ?", repoID).Count(&inv.DependentsTotal)
	s.DB.Where("repository_id = ?", repoID).Order("dependent_repos desc").
		Limit(tabRowCap).Find(&inv.Dependents)
	s.DB.Model(&db.Advisory{}).Where("repository_id = ?", repoID).Count(&inv.AdvisoriesTotal)
	s.DB.Where("repository_id = ?", repoID).Order("cvss_score desc").
		Limit(tabRowCap).Find(&inv.Advisories)
	inv.AdvisoryAudits = s.latestAdvisoryAuditStatuses(inv.Advisories)
	inv.KnownPURLs = s.lookupKnownPURLs(deps)
	inv.KnownURLs = s.lookupKnownURLs(inv.Dependents)
	return inv
}

type repoSubprojectView struct {
	Rows      []db.Subproject
	ScanCount map[string]int
}

func (s *Server) loadRepoSubprojectView(repoID uint) repoSubprojectView {
	view := repoSubprojectView{ScanCount: map[string]int{}}
	s.DB.Where("repository_id = ?", repoID).Order("path").Find(&view.Rows)
	if len(view.Rows) == 0 {
		return view
	}
	rows := make([]struct {
		SubPath string
		N       int
	}, 0)
	s.DB.Raw(`SELECT COALESCE(sub_path, '') AS sub_path, COUNT(*) AS n FROM scans
		WHERE repository_id = ? GROUP BY COALESCE(sub_path, '')`,
		repoID).Scan(&rows)
	for _, r := range rows {
		view.ScanCount[r.SubPath] = r.N
	}
	return view
}

func countFailedScans(scans []db.Scan) int {
	total := 0
	for _, sc := range scans {
		if sc.Status == db.ScanFailed {
			total++
		}
	}
	return total
}

// latestDepsCommit returns the commit of the latest successful dependencies
// scan: the run that owns the current Dependency rows (parseDependenciesOutput
// replaces them wholesale per repo). git-pkgs runs at the clone root, so
// manifest paths are repo-root-relative and resolve through the blob route at
// this commit; the Manifests column links to the in-app code browser when it's
// set. Returns "" when no such commit is recorded.
func (s *Server) latestDepsCommit(repoID uint) string {
	var commits []string
	s.DB.Model(&db.Scan{}).
		Joins("JOIN skills ON skills.id = scans.skill_id").
		Where("scans.repository_id = ? AND skills.output_kind = ? AND scans.status = ?",
			repoID, "dependencies", db.ScanDone).
		// Not(map) lets GORM's dialector quote the reserved-word column
		// against the model's table instead of hardcoding scans.`commit`.
		Not(map[string]any{"commit": ""}).
		Order("scans.id DESC").
		Limit(1).
		Pluck("scans.commit", &commits)
	if len(commits) > 0 {
		return commits[0]
	}
	return ""
}

func (s *Server) repoScan(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}
	groupMax, err := parseMaxCostUSD(r.FormValue("group_max_cost_usd"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if strings.TrimSpace(r.FormValue("rescan_mode")) == db.ScanRescanModeDiff {
		s.repoDiffScan(w, r, repo, groupMax)
		return
	}
	// The "New scan" button enqueues the deep-dive skill; everything else is
	// triggered either by the triage skill or by the explicit Run skill menu.
	var skill db.Skill
	if err := s.DB.Where("name = ? AND active = ?", deepDiveSkillName, true).First(&skill).Error; err != nil {
		http.Error(w, deepDiveSkillName+" skill is not installed", http.StatusPreconditionFailed)
		return
	}
	if _, err := s.enqueueSkillWith(r.Context(), repo.ID, skill.ID, ScanOpts{
		Model:           r.FormValue("model"),
		SubPath:         strings.TrimSpace(r.FormValue("sub_path")),
		RescanMode:      strings.TrimSpace(r.FormValue("rescan_mode")),
		ScanGroup:       uuid.NewString(),
		GroupMaxCostUSD: groupMax,
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.promoteScanned(r.Context(), repo.ID)
	s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
}

// promoteScanned marks a dependency as added by the user once a scan of it was
// queued. A failure is logged and never fails the request.
func (s *Server) promoteScanned(ctx context.Context, repoID uint) {
	if _, err := promoteOrigin(s.DB.WithContext(ctx), repoID); err != nil {
		s.Log.Warn("promote repository origin", "repo", repoID, "err", err)
	}
}

func (s *Server) repoDiffScan(w http.ResponseWriter, r *http.Request, repo db.Repository, groupMax float64) {
	model, subPath := r.FormValue("model"), strings.TrimSpace(r.FormValue("sub_path"))
	if r.FormValue("confirm_full") == "" {
		if c, ok := s.diffRescanFallbacks(r.Context(), repo, model, subPath, groupMax); ok {
			s.diffRescanConfirm(w, r, c)
			return
		}
	}
	queued, err := s.enqueueDiffRescanGroup(r.Context(), repo.ID, model, subPath, groupMax)
	if err != nil {
		if errors.Is(err, errDeepDiveMissing) {
			http.Error(w, err.Error(), http.StatusPreconditionFailed)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if queued > 0 {
		s.promoteScanned(r.Context(), repo.ID)
	}
	setFlash(w, Flash{Category: successKey, Title: fmt.Sprintf("Diff rescan queued %d scan(s)", queued)})
	s.redirect(w, r, fmt.Sprintf("/repositories/%d#rt3", repo.ID))
}

// diffRescanPreview is the "this diff rescan would cost a full scan" step.
type diffRescanPreview struct {
	RepoID    uint
	Model     string
	SubPath   string
	GroupMax  float64
	Fallbacks []string
	Err       string
}

// diffRescanPreviewTimeout caps the clone-cache fetch and git diffs the
// preview runs inside the request, which also hold the repository's cache
// lock. It is longer than branchListTimeout because a first preview clones.
const diffRescanPreviewTimeout = 30 * time.Second

// diffRescanFallbacks measures, before anything is enqueued, whether the
// diff-rescan group's scans would fall back to full scans. ok is false when
// every scan would scan the diff.
func (s *Server) diffRescanFallbacks(ctx context.Context, repo db.Repository, model, subPath string, groupMax float64) (diffRescanPreview, bool) {
	var active []string
	s.DB.Model(&db.Skill{}).Where("name IN ? AND active = ?", diffRescanSkillNames, true).
		Order("id").Pluck("name", &active)
	targets := make([]worker.DiffRescanTarget, 0, len(active))
	for _, name := range active {
		targets = append(targets, worker.DiffRescanTarget{Skill: name, Label: name})
	}
	var deepDives int64
	s.DB.Model(&db.Skill{}).Where("name = ? AND active = ?", deepDiveSkillName, true).Count(&deepDives)
	if deepDives > 0 && slices.Contains(active, threatModelSkillName) {
		targets = append(targets, deepDiveTargets(repo.ScanConfig)...)
	}
	c := diffRescanPreview{RepoID: repo.ID, Model: model, SubPath: subPath, GroupMax: groupMax}
	ctx, cancel := context.WithTimeout(ctx, diffRescanPreviewTimeout)
	defer cancel()
	fallbacks, err := s.Worker.DiffRescanFallbacks(ctx, repo, subPath, targets)
	if err != nil {
		c.Err = err.Error()
		return c, true
	}
	c.Fallbacks = fallbacks
	return c, len(fallbacks) > 0
}

// deepDiveTargets lists the deep-dives a completed threat-model fans out to:
// one per configured focus area, or one unscoped scan when none is configured.
// An invalid scan config fans out nothing. Each inherits the threat-model's
// rescan mode.
func deepDiveTargets(scanConfig string) []worker.DiffRescanTarget {
	config, err := repoconfig.Parse(scanConfig)
	if err != nil {
		return nil
	}
	if len(config.FocusAreas) == 0 {
		return []worker.DiffRescanTarget{{Skill: deepDiveSkillName, Label: deepDiveSkillName, Parent: threatModelSkillName}}
	}
	var targets []worker.DiffRescanTarget
	for _, area := range fanOutFocusAreas(config) {
		raw, err := repoconfig.EncodeFocusAreaJSON(area)
		if err != nil {
			continue
		}
		targets = append(targets, worker.DiffRescanTarget{
			Skill: deepDiveSkillName, FocusArea: raw, Label: deepDiveSkillName + " (" + area.Name + ")", Parent: threatModelSkillName,
		})
	}
	return targets
}

// diffRescanConfirm renders the confirmation step: an OOB panel on the repo
// page for htmx clients, a standalone page for plain form posts.
func (s *Server) diffRescanConfirm(w http.ResponseWriter, r *http.Request, c diffRescanPreview) {
	if !isHX(r) {
		s.render(w, r, "diff_rescan_confirm.html", map[string]any{"Confirm": c})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, "diff-rescan-confirm-oob", c); err != nil {
		s.Log.Error("render diff-rescan-confirm-oob", "err", err)
	}
}

var errDeepDiveMissing = errors.New(deepDiveSkillName + " skill is not installed")

var diffRescanSkillNames = []string{reconSkillName, historySkillName, "embedded-native", threatModelSkillName, "semgrep", "betterleaks"}

// enqueueDiffRescanGroup enqueues recon, history, embedded-native, threat-model,
// semgrep, and betterleaks as one diff-rescan group. A completed threat-model
// fans out the deep-dive scans.
// Missing auxiliary skills are tolerated; a missing deep-dive is
// errDeepDiveMissing, checked before the first enqueue so the group is
// all-or-nothing. Shared by the "Diff rescan" button and the scheduler.
func (s *Server) enqueueDiffRescanGroup(ctx context.Context, repoID uint, model, subPath string, groupMax float64) (int, error) {
	var deepDive db.Skill
	if err := s.DB.Where("name = ? AND active = ?", deepDiveSkillName, true).First(&deepDive).Error; err != nil {
		return 0, errDeepDiveMissing
	}
	group := uuid.NewString()
	queued := 0
	for _, name := range diffRescanSkillNames {
		var skill db.Skill
		if err := s.DB.Where("name = ? AND active = ?", name, true).First(&skill).Error; err != nil {
			continue
		}
		if _, err := s.enqueueSkillWith(ctx, repoID, skill.ID, ScanOpts{
			Model:           model,
			SubPath:         subPath,
			RescanMode:      db.ScanRescanModeDiff,
			ScanGroup:       group,
			GroupMaxCostUSD: groupMax,
		}); err != nil {
			return queued, err
		}
		queued++
	}
	return queued, nil
}

// repoScanAll is the bulk equivalent of the per-subproject "Scan" button: it
// enqueues the deep-dive skill for every detected subproject on the repo, so
// the operator doesn't have to click through the list one row at a time.
// Subprojects that already have a queued or running deep-dive scan are skipped,
// so re-clicking the button doesn't pile up duplicate jobs.
func (s *Server) repoScanAll(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}
	var skill db.Skill
	if err := s.DB.Where("name = ? AND active = ?", deepDiveSkillName, true).First(&skill).Error; err != nil {
		setFlash(w, Flash{Category: errorKey, Title: deepDiveSkillName + " skill is not installed"})
		s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
		return
	}

	var subprojects []db.Subproject
	s.DB.Where("repository_id = ?", repo.ID).Order("path").Find(&subprojects)

	model := r.FormValue("model")
	groupMax, err := parseMaxCostUSD(r.FormValue("group_max_cost_usd"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	// One shared group across the whole fan-out: every subproject deep-dive
	// enqueued by this click is a sibling, so each can read the others'
	// findings via ?scan_group= while they run in parallel.
	group := uuid.NewString()
	var queued, skipped, errored int
	for _, sub := range subprojects {
		subPath := sub.ScanSubPath()
		var inflight int64
		db.ProductionScans(s.DB.Model(&db.Scan{})).
			Where("repository_id = ? AND sub_path = ? AND skill_id = ? AND status IN ?",
				repo.ID, subPath, skill.ID, []db.ScanStatus{db.ScanQueued, db.ScanRunning}).
			Where("COALESCE(focus_area, '') = '' AND COALESCE(exploration_mode, '') = ''").
			Count(&inflight)
		if inflight > 0 {
			skipped++
			continue
		}
		if _, err := s.enqueueSkillWith(r.Context(), repo.ID, skill.ID, ScanOpts{
			Model:           model,
			SubPath:         subPath,
			ScanGroup:       group,
			GroupMaxCostUSD: groupMax,
		}); err != nil {
			errored++
			continue
		}
		queued++
	}
	if queued > 0 {
		s.promoteScanned(r.Context(), repo.ID)
	}
	setFlash(w, scanAllToast(queued, skipped, errored))
	// Land on the Scans tab so the operator can watch the jobs run.
	s.redirect(w, r, fmt.Sprintf("/repositories/%d#rt3", repo.ID))
}

func scanAllToast(queued, skipped, errored int) Flash {
	if queued == 0 && skipped == 0 && errored == 0 {
		return Flash{Category: successKey, Title: "No subprojects to scan"}
	}
	parts := []string{fmt.Sprintf("%d queued", queued)}
	if skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d already running", skipped))
	}
	if errored > 0 {
		parts = append(parts, fmt.Sprintf("%d errored", errored))
	}
	cat := successKey
	switch {
	case errored > 0:
		cat = errorKey
	case queued == 0:
		cat = warningKey
	}
	return Flash{Category: cat, Title: "Scan all: " + strings.Join(parts, ", ")}
}

// repoDelete removes a repository and every row that hangs off it, then
// drops its on-disk clone cache. Every linked table is deleted explicitly
// inside one transaction rather than leaning on ON DELETE CASCADE, which is
// unreliable here: sqlite's foreign_keys pragma is per-connection and set on
// only one pooled connection. The order matters because foreign_keys *is*
// enforced on the connection that ends up serving the delete in production:
//   - scans.finding_id -> findings.id is NO ACTION (verify/patch scans are
//     finding-scoped), so that link is nulled first or findings can't go.
//   - finding_labels_join.finding_id is also NO ACTION, so the join rows go
//     before the findings they reference.
//   - findings are deleted before scans (findings.scan_id is the cascade
//     direction; the reverse link was already nulled).
//
// Maintainers are shared across repos, so only the join rows go; matched SBOM
// packages belong to their upload, so their cross-reference is nulled rather
// than deleted. The filesystem removal runs after the commit so a failed
// transaction never strands a live repo row with its clone deleted.
func (s *Server) repoDelete(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}

	deleted, err := s.deleteRepository(repo)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			setFlash(w, Flash{Category: warningKey, Title: "Repository not found", Description: "The repository has already been deleted."})
			s.redirect(w, r, "/")
			return
		}
		message := "The repository could not be deleted. Check the server logs for details."
		if errors.Is(err, errRepositoryDeleteInFlight) {
			message = err.Error()
		} else {
			s.Log.Error("delete repository", "repo", repo.ID, "err", err)
		}
		setFlash(w, Flash{Category: errorKey, Title: "Repository not deleted", Description: message})
		s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
		return
	}
	s.removeRepositoryArtifacts(deleted)

	setFlash(w, Flash{Category: "success", Title: "Repository deleted",
		Description: repo.Name + " and all its scans, findings and cached clone were removed."})
	s.redirect(w, r, "/")
}

type deletedRepository struct {
	Repo            db.Repository
	ScanIDs         []uint
	ConversationIDs []uint
}

var errRepositoryDeleteInFlight = errors.New("repository has queued or running scans, or a linked paused scan on another repository")

func (s *Server) deleteRepository(repo db.Repository) (deletedRepository, error) {
	deleted := deletedRepository{Repo: repo}

	err := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("id = ?", repo.ID).First(&repo).Error; err != nil {
			return err
		}
		deleted.Repo = repo
		if err := checkRepositoryDeleteInFlight(tx, repo.ID); err != nil {
			return err
		}
		// Collected before the transaction deletes the scan rows: each scan's
		// per-scan workspace and claude session store under DataDir are reclaimed
		// after the commit.
		if err := tx.Model(&db.Scan{}).Where("repository_id = ?", repo.ID).Pluck("id", &deleted.ScanIDs).Error; err != nil {
			return err
		}
		// Chat conversation workspaces are reclaimed after the commit, same as
		// scan workspaces. Finding-scoped conversations carry the finding's
		// repository_id, so this covers them too.
		if err := tx.Model(&db.Conversation{}).Where("repository_id = ?", repo.ID).Pluck("id", &deleted.ConversationIDs).Error; err != nil {
			return err
		}
		if err := tx.Model(&db.Scan{}).Where(findingsOfRepo, repo.ID).
			Update("finding_id", nil).Error; err != nil {
			return err
		}
		if err := deleteFindingChildren(tx, repo.ID); err != nil {
			return err
		}
		if err := tx.Where("sbom_upload_id IN (SELECT id FROM sbom_uploads WHERE repository_id = ?)", repo.ID).
			Delete(&db.SBOMPackage{}).Error; err != nil {
			return err
		}
		if err := tx.Where("scan_id IN (SELECT id FROM scans WHERE repository_id = ?)", repo.ID).Delete(&db.ScanPreflightReceipt{}).Error; err != nil {
			return err
		}
		for _, child := range []any{
			&db.Finding{}, &db.Scan{}, &db.Subproject{}, &db.Dependency{},
			&db.Dependent{}, &db.Package{}, &db.Advisory{}, &db.AdvisoryAudit{}, &db.SBOMUpload{},
			&db.PackageAlternative{}, &db.ExpectedFinding{}, &db.ComplianceControl{}, &db.ScanGroupBudget{}, &db.ImportArtifact{},
			&db.CandidateAssessment{},
		} {
			if err := tx.Where("repository_id = ?", repo.ID).Delete(child).Error; err != nil {
				return err
			}
		}
		// Generated snapshots for the deleted repo were removed above via
		// repository_id; packages in other uploads that resolved to this repo
		// as their source keep their row but drop the pointer.
		if err := tx.Model(&db.SBOMPackage{}).Where("source_repository_id = ?", repo.ID).
			Update("source_repository_id", nil).Error; err != nil {
			return err
		}
		if err := tx.Exec("DELETE FROM repository_maintainers WHERE repository_id = ?", repo.ID).Error; err != nil {
			return err
		}
		if err := deleteRepoConversations(tx, repo.ID); err != nil {
			return err
		}
		if err := reopenRepoInterchangeRecords(tx, repo.ID); err != nil {
			return err
		}
		return deleteRepositoryWithAudit(tx, repo)
	})
	if err != nil {
		return deletedRepository{}, err
	}
	return deleted, nil
}

// checkRepositoryDeleteInFlight matches scans by the *finding's* repo, not the
// scan's own: a finding-scoped scan can in principle live on a different
// repository_id than the finding it points at, and any scan referencing a
// doomed finding must have its NO ACTION link cleared or the finding delete 787s.
//
// Paused scans owned by this repo are removed in this transaction.
// Resume uses a conditional UPDATE, so it cannot resurrect a deleted
// scan. A paused scan on another repo survives this deletion and must
// retain its finding until it finishes, just like other in-flight work.
func checkRepositoryDeleteInFlight(tx *gorm.DB, repoID uint) error {
	var inFlight int64
	if err := tx.Model(&db.Scan{}).
		Where("(repository_id = ? OR "+findingsOfRepo+") AND status IN ?", repoID, repoID, inFlightScanStatuses()).
		Where("NOT (repository_id = ? AND status = ?)", repoID, db.ScanPaused).
		Count(&inFlight).Error; err != nil {
		return err
	}
	if inFlight > 0 {
		return fmt.Errorf("%w; finish or cancel active scans (resume paused scans first) before deleting; %d linked scan(s) remain", errRepositoryDeleteInFlight, inFlight)
	}
	return nil
}

func (s *Server) removeRepositoryArtifacts(deleted deletedRepository) {
	if err := os.RemoveAll(worker.RepoCacheRoot(s.Worker.DataDir, deleted.Repo.URL)); err != nil {
		s.Log.Error("repoDelete: remove clone cache", "repo", deleted.Repo.ID, "err", err)
	}
	for _, id := range deleted.ScanIDs {
		if err := s.Worker.RemoveScanArtifacts(id); err != nil {
			s.Log.Error("repoDelete: remove scan workspace", "scan", id, "err", err)
		}
	}
	for _, id := range deleted.ConversationIDs {
		if err := s.Worker.RemoveChatArtifacts(id); err != nil {
			s.Log.Error("repoDelete: remove chat workspace", "conv", id, "err", err)
		}
	}
}

type deletedFinding struct {
	ConversationIDs []uint
}

var errFindingDeleteInFlight = errors.New("finding has queued, running, or paused scans")

func (s *Server) deleteFinding(finding db.Finding) (deletedFinding, error) {
	var deleted deletedFinding
	err := s.DB.Transaction(func(tx *gorm.DB) error {
		var inFlight int64
		if err := tx.Model(&db.Scan{}).
			Where("finding_id = ? AND status IN ?", finding.ID, inFlightScanStatuses()).
			Count(&inFlight).Error; err != nil {
			return err
		}
		if inFlight > 0 {
			return fmt.Errorf("%w; cancel or wait for %d linked scan(s) before deleting", errFindingDeleteInFlight, inFlight)
		}
		if err := tx.Model(&db.Conversation{}).Where("finding_id = ?", finding.ID).
			Pluck("id", &deleted.ConversationIDs).Error; err != nil {
			return err
		}
		if err := tx.Model(&db.Scan{}).Where("finding_id = ?", finding.ID).
			Update("finding_id", nil).Error; err != nil {
			return err
		}
		if err := tx.Exec("DELETE FROM finding_labels_join WHERE finding_id = ?", finding.ID).Error; err != nil {
			return err
		}
		if err := deleteReviewConfirmations(tx, "finding_id = ?", finding.ID); err != nil {
			return err
		}
		for _, child := range findingChildModels() {
			if err := tx.Where("finding_id = ?", finding.ID).Delete(child).Error; err != nil {
				return err
			}
		}
		if err := deleteFindingConversations(tx, finding.ID); err != nil {
			return err
		}
		return tx.Delete(&finding).Error
	})
	if err != nil {
		return deletedFinding{}, err
	}
	return deleted, nil
}

func inFlightScanStatuses() []db.ScanStatus {
	return []db.ScanStatus{db.ScanQueued, db.ScanRunning, db.ScanPaused}
}

func (s *Server) removeFindingArtifacts(deleted deletedFinding) {
	for _, id := range deleted.ConversationIDs {
		if err := s.Worker.RemoveChatArtifacts(id); err != nil {
			s.Log.Error("deleteFinding: remove chat workspace", "conv", id, "err", err)
		}
	}
}

// findingsOfRepo matches the rows linked to a repository's findings. Written
// as a subquery rather than a materialised id list, which could exceed
// sqlite's variable limit on a repository with many findings.
const findingsOfRepo = "finding_id IN (SELECT id FROM findings WHERE repository_id = ?)"

// deleteFindingChildren removes the rows hanging off a repository's findings.
// These normally cascade from the finding delete, but are removed explicitly
// so cleanup stays correct even when foreign_keys happens to be off on the
// connection serving the delete.
func deleteFindingChildren(tx *gorm.DB, repoID uint) error {
	if err := tx.Exec("DELETE FROM finding_labels_join WHERE "+findingsOfRepo, repoID).Error; err != nil {
		return err
	}
	if err := deleteReviewConfirmations(tx, findingsOfRepo, repoID); err != nil {
		return err
	}
	for _, child := range findingChildModels() {
		if err := tx.Where(findingsOfRepo, repoID).Delete(child).Error; err != nil {
			return err
		}
	}
	return nil
}

// deleteReviewConfirmations removes confirmations that rely on the reviews of
// the findings matched by where. A confirmation's finding_id is the revalidated
// finding, not the reviewed one, so deleting children by finding_id alone would
// orphan confirmations that point at a deleted review. It must run before the
// reviews themselves are deleted.
func deleteReviewConfirmations(tx *gorm.DB, where string, args ...any) error {
	return tx.Exec("DELETE FROM feedback_confirmations WHERE review_id IN (SELECT id FROM finding_reviews WHERE "+where+")", args...).Error
}

// findingChildModels is shared by repository and individual finding deletion
// so both paths remain complete when a new finding-owned table is introduced.
// Validations precede attempts because they reference them independently of
// the finding relationship.
func findingChildModels() []any {
	return []any{
		&db.FindingNote{}, &db.FindingCommunication{}, &db.FindingReference{},
		&db.FindingHistory{}, &db.FindingDependent{}, &db.FindingReview{}, &db.FeedbackConfirmation{}, &db.DisclosureSubmission{},
		&db.FindingVerification{}, &db.FindingAttackPath{}, &db.FindingObservation{}, &db.FindingPoC{}, &db.ImportArtifact{},
		&db.RemediationValidation{}, &db.RemediationAttempt{},
	}
}

// deleteRepoConversations removes a repository's chat conversations and their
// messages. Finding-scoped conversations carry the finding's repository_id, so
// matching on it covers them too.
func deleteRepoConversations(tx *gorm.DB, repoID uint) error {
	if err := tx.Exec("DELETE FROM chat_messages WHERE conversation_id IN (SELECT id FROM conversations WHERE repository_id = ?)", repoID).Error; err != nil {
		return err
	}
	return tx.Where("repository_id = ?", repoID).Delete(&db.Conversation{}).Error
}

// reopenRepoInterchangeRecords re-opens the peer records already applied to a
// repository that is being deleted. The records themselves are not children
// of it and stay: their stamp only ever meant "that row carries it", and
// leaving it set would keep the next import pass from re-applying a
// still-standing opt-out to the row a re-added repository gets.
func reopenRepoInterchangeRecords(tx *gorm.DB, repoID uint) error {
	return tx.Model(&db.InterchangeRecord{}).Where("applied_repository_id = ?", repoID).
		Updates(map[string]any{"applied_at": nil, "applied_repository_id": 0}).Error
}

func deleteFindingConversations(tx *gorm.DB, findingID uint) error {
	if err := tx.Exec("DELETE FROM chat_messages WHERE conversation_id IN (SELECT id FROM conversations WHERE finding_id = ?)", findingID).Error; err != nil {
		return err
	}
	return tx.Where("finding_id = ?", findingID).Delete(&db.Conversation{}).Error
}

// repoDisclosureChannel lets the analyst overwrite (or clear) the
// disclosure channel that the maintainers skill wrote onto the repo.
// Empty submission clears the field.
func (s *Server) repoDisclosureChannel(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	var repo db.Repository
	if err := s.DB.First(&repo, id).Error; err != nil {
		http.NotFound(w, r)
		return
	}
	// Not trimmed here: SetDisclosureChannel trims, and it has to, since the
	// comparison that decides whether to re-stamp the route record's
	// verified_at is made against the trimmed value.
	if err := db.SetDisclosureChannel(s.DB, repo.ID, r.FormValue("disclosure_channel"), db.SourceAnalyst, ""); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
}

// repoScheduleUpdate saves a repository's recurring-scan settings:
// its schedule (empty = inherit the global default, "off" = disabled,
// "daily"/"weekly"/cron otherwise) and optional upstream URL for staging
// copies. NextScheduledScanAt resets to null so the next scheduler tick
// recomputes it from the new schedule.
func (s *Server) repoScheduleUpdate(w http.ResponseWriter, r *http.Request) {
	repo, ok := loadByID[db.Repository](s, w, r)
	if !ok {
		return
	}
	schedule := strings.TrimSpace(r.FormValue("scan_schedule"))
	if schedule == "custom" {
		schedule = strings.TrimSpace(r.FormValue("scan_schedule_cron"))
	}
	if schedule != "" && schedule != ScheduleOff {
		if _, err := ScheduleNext(schedule, time.Now()); err != nil {
			http.Error(w, "invalid schedule: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}
	upstream := strings.TrimSpace(r.FormValue("upstream_url"))
	if upstream != "" && !strings.HasPrefix(upstream, "https://") {
		http.Error(w, "upstream URL must start with https://", http.StatusUnprocessableEntity)
		return
	}
	if upstream != "" {
		input, err := ParseRepoInput(upstream)
		if err != nil {
			http.Error(w, strings.Replace(err.Error(), "repository URL", "upstream URL", 1), http.StatusUnprocessableEntity)
			return
		}
		upstream = input.CloneURL
	}
	if err := s.DB.Model(&db.Repository{}).Where("id = ?", repo.ID).Updates(map[string]any{
		"scan_schedule":          schedule,
		"upstream_url":           upstream,
		"next_scheduled_scan_at": nil,
	}).Error; err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	setFlash(w, Flash{Category: successKey, Title: "Scan schedule updated"})
	s.redirect(w, r, fmt.Sprintf("/repositories/%d", repo.ID))
}

// ScanOpts carries the optional inputs to an enqueue call. Keeps the
// enqueue signature from drifting into an unreadable positional list as
// new options (SubPath, FindingID, Model) accumulate.
type ScanOpts struct {
	// AuditRetry marks operator retries only, not automatic child scans or reruns.
	AuditRetry bool
	// AuditDisclosure marks launches of the external-reporting skills (disclose,
	// report-upstream and public-issue) from the browser or the skill API.
	AuditDisclosure bool
	// AuditSource is who launched an audited run; empty means the analyst.
	AuditSource db.FindingSource
	Model       string
	Effort      string
	FindingID   *uint
	DependentID *uint
	// BaselineScanID marks a fix-validation anchor scan and pins the baseline
	// scan it diffs against. See validate_fix.go.
	BaselineScanID *uint
	// RemediationAttemptID pins a re-attack to the exact gated patch selected
	// at enqueue time. It is nil for every other skill.
	RemediationAttemptID *uint
	SubPath              string
	// ScopeMode overrides the instance-default subproject staging mode
	// ("hard"|"soft") for this scan. Empty inherits config.SubprojectScope.
	// Carried on retry/resume so a run reproduces the mode it actually used,
	// including one the automatic soft fallback widened to.
	ScopeMode string
	Ref       string
	Profile   string
	// EgressPolicy names a scan_egress_policies entry. It is operator-only:
	// only the repository page form and the operator retry paths fill it.
	// It must never be filled from the skill API or a follow-up hook, except
	// autoEnqueueCandidateScans, which copies it from the baseline row.
	EgressPolicy string
	// MaxCostUSD is the optional per-scan spend cap in USD. 0 means no cap.
	// Negative, NaN and infinite values are rejected with ErrInvalidMaxCost.
	MaxCostUSD float64
	// GroupMaxCostUSD is the optional spend cap shared by every scan in
	// ScanGroup. Only the launch that creates the group sets it; scans that join
	// later inherit it by group. 0 means no cap. Validated like MaxCostUSD.
	GroupMaxCostUSD float64
	// RescanMode requests full or diff coverage. Empty preserves the existing
	// full-scan behavior. A requested diff scan can fall back to full coverage
	// once the worker resolves the clone and baseline.
	RescanMode string
	// DiffBaseScanID pins the baseline for a diff rescan. Nil asks the worker
	// to choose the latest compatible same-skill completed scan.
	DiffBaseScanID *uint
	// ScanGroup tags this scan as part of a parallel batch so in-flight audit
	// skills can list sibling findings before re-filing them. Empty
	// when the scan is not part of a batch.
	ScanGroup string
	// FocusArea is the complete audit focus serialized as JSON. It is an
	// internal orchestration input, not an operator-supplied API field.
	FocusArea          string
	TriageScanID       *uint
	FallbackFromScanID *uint
	ExplorationMode    string
	ExplorationPath    string
	// SessionID and ResumedFromScanID carry a failed scan's claude session
	// into its retry so the new run continues the conversation with
	// `claude -p --resume` instead of restarting from turn 0. Both empty
	// on a normal (non-resuming) enqueue. See scanRetry.
	SessionID         string
	ResumedFromScanID *uint
	// ParentScanID records the scan this enqueue is a rerun of. Unlike
	// ResumedFromScanID it is the immediate parent and is set on every
	// retry, including retries that start a fresh harness session, so the
	// rerun chain stays walkable hop by hop. Nil on a first-time enqueue.
	ParentScanID         *uint
	VerificationFeedback string
	// ImportPayload is an ingest report or a retained reflection snapshot;
	// the worker stages it at import/report. Empty for other enqueues.
	ImportPayload []byte
	// Candidate marks the scan as a candidate experiment run. Only
	// autoEnqueueCandidateScans sets it, and enqueueSkillWith overwrites it
	// from the parent row whenever ParentScanID is set. A form or the skill
	// API never fills it.
	Candidate *CandidateLink
}

// CandidateLink is the candidate marker written once onto a new scan row.
type CandidateLink struct {
	Experiment   string
	OfScanID     uint
	ConfigSHA256 string
}

// enqueueSkillScoped is a thin shim preserved for call sites that already
// pass a finding id. New code should prefer enqueueSkillWith + ScanOpts.
func (s *Server) enqueueSkillScoped(ctx context.Context, repoID, skillID uint, findingID *uint, model string) (uint, error) {
	return s.enqueueSkillWith(ctx, repoID, skillID, ScanOpts{Model: model, FindingID: findingID})
}

// enqueueRepoScopedSkillIfIdle serializes the open-scan check and enqueue for
// repo-scoped auto-enqueue paths (advisory audit, finding-dedup) under
// agentEnqueueMu so concurrent scan finalizers cannot both pass the check.
func (s *Server) enqueueRepoScopedSkillIfIdle(ctx context.Context, repoID, skillID uint) error {
	s.agentEnqueueMu.Lock()
	defer s.agentEnqueueMu.Unlock()
	// These auto-enqueue paths (advisory audit, finding-dedup) are repo-root
	// scoped, never sub-path scoped.
	if s.hasOpenRepoScopedScan(repoID, skillID, "") {
		return nil
	}
	_, err := s.enqueueSkillWith(ctx, repoID, skillID, ScanOpts{})
	return err
}

// enqueueFindingScopedSkillIfIdle serializes the open-scan check and enqueue
// for finding-scoped auto-enqueue paths (revalidate, verify) under
// agentEnqueueMu. Avoids piling duplicate work onto the queue when the same
// finding is observed by both an import and a rescan, or when two findings
// parsers race. opts.FindingID is set from findingID; callers pass only the
// extra opts they need (Profile).
func (s *Server) enqueueFindingScopedSkillIfIdle(ctx context.Context, repoID, findingID, skillID uint, opts ScanOpts) error {
	s.agentEnqueueMu.Lock()
	defer s.agentEnqueueMu.Unlock()
	if s.hasOpenFindingScopedScan(findingID, skillID) {
		return nil
	}
	opts.FindingID = &findingID
	_, err := s.enqueueSkillWith(ctx, repoID, skillID, opts)
	return err
}

// enqueueSkillWith creates a skill scan using the given ScanOpts. Empty
// fields default cleanly: unset FindingID means not-finding-scoped, empty
// SubPath means root-scoped. Model precedence is: explicit opts.Model >
// the skill's preferred Model > the high tier. Concrete model IDs win as-is;
// tier names resolve through Settings. Effort precedence is:
// explicit opts.Effort > the runtime default effort.
func (s *Server) enqueueSkillWith(ctx context.Context, repoID, skillID uint, opts ScanOpts) (uint, error) {
	var repo db.Repository
	if err := s.DB.Select("id, url, federation_opt_out_at").First(&repo, repoID).Error; err != nil {
		return 0, err
	}
	if repo.FederationOptedOut() {
		return 0, ErrRepoFederationOptOut
	}
	sk, hasSkill, err := s.skillEnqueuePreflight(repo, skillID, opts)
	if err != nil {
		return 0, err
	}
	switch opts.RescanMode {
	case "", db.ScanRescanModeFull:
		opts.RescanMode = db.ScanRescanModeFull
	case db.ScanRescanModeDiff:
	default:
		return 0, fmt.Errorf("%w: %q", ErrInvalidRescanMode, opts.RescanMode)
	}
	if err := validateEnqueueInputs(opts); err != nil {
		return 0, err
	}
	if opts.EgressPolicy != "" && !slices.Contains(s.ScanEgressPolicies, opts.EgressPolicy) {
		return 0, fmt.Errorf("%w: %q", ErrUnknownEgressPolicy, opts.EgressPolicy)
	}
	if err := s.resolveCandidateEnqueue(&opts, sk); err != nil {
		return 0, err
	}
	if err := normalizeFocusArea(&opts); err != nil {
		return 0, err
	}
	if err := s.refuseClaimedOutreach(ctx, opts, sk, hasSkill); err != nil {
		return 0, err
	}
	if err := normalizeVerificationOpts(&opts, sk.Name); err != nil {
		return 0, err
	}
	if !ValidModelPreference(opts.Model) && hasSkill {
		opts.Model = sk.Model
	}
	// Overage fallback: while the subscription is past its included quota, rewrite
	// the expensive tiers (max/high, and the empty default that resolves to high)
	// to mid (Sonnet), when enabled. An explicit concrete model id is left alone.
	// The resolved model is snapshotted onto the scan below, so this applies to
	// scans enqueued from now on (including triage's fan-out), not queued ones.
	opts.Model = applyOverageDowngrade(opts.Model, s.Worker.ShouldDowngradeModel())
	opts.Model = resolveModelPreference(s.DB, opts.Model, s.DefaultModel())
	if !ValidEffort(opts.Effort) {
		opts.Effort = s.DefaultEffort()
	}
	kind := worker.JobSkill
	if opts.DependentID != nil {
		kind = worker.JobExposure
	}
	scan := db.Scan{
		RepositoryID:         repoID,
		Kind:                 kind,
		Status:               db.ScanQueued,
		StatusPriority:       db.StatusPriorityFor(db.ScanQueued),
		Model:                opts.Model,
		Effort:               opts.Effort,
		SkillID:              &skillID,
		SkillVersion:         sk.Version,
		SkillSchemaVersion:   skillSchemaVersion(sk),
		SkillName:            sk.Name,
		FindingID:            opts.FindingID,
		DependentID:          opts.DependentID,
		BaselineScanID:       opts.BaselineScanID,
		RemediationAttemptID: opts.RemediationAttemptID,
		SubPath:              opts.SubPath,
		ScopeMode:            opts.ScopeMode,
		ScanGroup:            opts.ScanGroup,
		FocusArea:            opts.FocusArea,
		TriageScanID:         opts.TriageScanID,
		FallbackFromScanID:   opts.FallbackFromScanID,
		ExplorationMode:      opts.ExplorationMode,
		ExplorationPath:      opts.ExplorationPath,
		Ref:                  opts.Ref,
		RescanMode:           opts.RescanMode,
		DiffBaseScanID:       opts.DiffBaseScanID,
		Profile:              opts.Profile,
		EgressPolicy:         opts.EgressPolicy,
		MaxCostUSD:           opts.MaxCostUSD,
		SessionID:            opts.SessionID,
		ResumedFromScanID:    opts.ResumedFromScanID,
		ParentScanID:         opts.ParentScanID,
		VerificationFeedback: opts.VerificationFeedback,
		ImportPayload:        opts.ImportPayload,
		SkillsRepoSHA:        s.SkillsRepoSHA,
		APIToken:             NewAPIToken(),
	}
	if c := opts.Candidate; c != nil {
		of := c.OfScanID
		scan.CandidateExperiment, scan.CandidateOfScanID, scan.CandidateConfigSHA256 = c.Experiment, &of, c.ConfigSHA256
	}
	if err := s.validateExploratoryEnqueue(&scan, &sk); err != nil {
		return 0, err
	}
	// The opt-out check at the top of this function ran before every field above
	// was resolved, so re-check it inside the creating transaction: the row is
	// write-locked from the INSERT until commit, which leaves an opt-out only two
	// places to land. Before the INSERT, and the read below sees it and rolls the
	// scan back; after the commit, and the sweep that follows recording it finds a
	// queued row to cancel. Reading before the INSERT instead would put the window
	// back where it was, just narrower.
	if err := s.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&scan).Error; err != nil {
			return err
		}
		if err := prepareCreatedScan(tx, &scan, opts); err != nil {
			return err
		}
		var live db.Repository
		if err := tx.Select("id, federation_opt_out_at").First(&live, repoID).Error; err != nil {
			return err
		}
		if live.FederationOptedOut() {
			return ErrRepoFederationOptOut
		}
		return logScanCreated(ctx, tx, scan, opts)
	}); err != nil {
		return 0, err
	}
	prio := worker.PrioScan
	if opts.FindingID != nil {
		prio = worker.PrioFinding
	}
	if err := s.Queue.Enqueue(ctx, kind, scan.ID, prio); err != nil {
		return 0, s.scanEnqueueFailure(scan, err, opts.AuditRetry)
	}
	if opts.Candidate == nil {
		s.DB.Model(&db.Repository{}).Where("id = ?", repoID).Update("updated_at", time.Now())
	}
	// Published without the scan ID on purpose: no open page holds a row for a
	// scan that did not exist a moment ago, so the lists re-fetch their table
	// rather than trying to swap a row that is not there.
	s.publishScanList(repoID)
	return scan.ID, nil
}

func normalizeFocusArea(opts *ScanOpts) error {
	if strings.TrimSpace(opts.FocusArea) == "" {
		return nil
	}
	area, err := repoconfig.DecodeFocusAreaJSON(opts.FocusArea)
	if err != nil {
		return fmt.Errorf("invalid scan focus area: %w", err)
	}
	opts.FocusArea, err = repoconfig.EncodeFocusAreaJSON(area)
	if err != nil {
		return fmt.Errorf("encode scan focus area: %w", err)
	}
	return nil
}

// prepareCreatedScan runs the checks and writes that must land in the same
// transaction as the new scan row.
func prepareCreatedScan(tx *gorm.DB, scan *db.Scan, opts ScanOpts) error {
	if err := checkExploratoryDuplicate(tx, scan); err != nil {
		return err
	}
	return db.SetScanGroupBudget(tx, scan.ScanGroup, scan.RepositoryID, opts.GroupMaxCostUSD)
}

func (s *Server) skillEnqueuePreflight(repo db.Repository, skillID uint, opts ScanOpts) (db.Skill, bool, error) {
	var sk db.Skill
	hasSkill := s.DB.Select("name, version, metadata, requires_remote, requires_profile, model, source_path").First(&sk, skillID).Error == nil
	if hasSkill && opts.FindingID != nil {
		if err := s.ensureFindingReportable(*opts.FindingID, sk.Name); err != nil {
			return db.Skill{}, false, err
		}
	}
	if repo.IsLocal() && hasSkill && sk.RequiresRemote {
		return db.Skill{}, false, fmt.Errorf("%w: %q", ErrSkillRequiresRemote, sk.Name)
	}
	if hasSkill && sk.RequiresProfile != "" && opts.Profile != "" && opts.Profile != sk.RequiresProfile {
		return db.Skill{}, false, fmt.Errorf("%w: %q needs %q, got %q", ErrSkillProfileMismatch, sk.Name, sk.RequiresProfile, opts.Profile)
	}
	return sk, hasSkill, nil
}

const (
	billion  = 1_000_000_000
	million  = 1_000_000
	thousand = 1_000
)

func bignum(n any) string {
	var v int64
	switch x := n.(type) {
	case int:
		v = int64(x)
	case int64:
		v = x
	default:
		return fmt.Sprint(n)
	}
	switch {
	case v >= billion:
		return fmt.Sprintf("%.1fB", float64(v)/float64(billion))
	case v >= million:
		return fmt.Sprintf("%.1fM", float64(v)/float64(million))
	case v >= thousand*10:
		return fmt.Sprintf("%.1fK", float64(v)/float64(thousand))
	default:
		return fmt.Sprint(v)
	}
}

// DepGroup is a dependency deduplicated by name+ecosystem, with all manifest
// paths and the best version (lockfile wins over manifest).
type DepGroup struct {
	db.Dependency
	Manifests []string
}

func groupDeps(deps []db.Dependency) []DepGroup {
	type key struct{ Name, Eco string }
	order := []key{}
	m := map[key]*DepGroup{}
	for _, d := range deps {
		k := key{d.Name, d.Ecosystem}
		g, ok := m[k]
		if !ok {
			g = &DepGroup{Dependency: d}
			m[k] = g
			order = append(order, k)
		}
		g.Manifests = append(g.Manifests, d.ManifestPath)
		if preferDependencyForGroup(d, g.Dependency) {
			g.Dependency = d
		}
	}
	out := make([]DepGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *m[k])
	}
	return out
}

func preferDependencyForGroup(a, b db.Dependency) bool {
	aRuntime, bRuntime := db.DependencyVisibleByDefault(a.DependencyType), db.DependencyVisibleByDefault(b.DependencyType)
	if aRuntime != bRuntime {
		return aRuntime
	}
	return a.ManifestKind == "lockfile" && b.ManifestKind != "lockfile"
}

func (s *Server) lookupKnownPURLs(deps []DepGroup) map[string]uint {
	m := map[string]uint{}
	if len(deps) == 0 {
		return m
	}
	purls := make([]string, 0, len(deps))
	for _, d := range deps {
		if d.PURL != "" {
			purls = append(purls, d.PURL)
			if base, _, ok := strings.Cut(d.PURL, "?"); ok {
				purls = append(purls, base)
			}
		}
	}
	if len(purls) == 0 {
		return m
	}
	var rows []struct {
		PURL         string
		RepositoryID uint
	}
	s.DB.Model(&db.Package{}).Select("p_url, repository_id").
		Where("p_url IN ?", purls).Find(&rows)
	for _, r := range rows {
		m[r.PURL] = r.RepositoryID
		if base, _, ok := strings.Cut(r.PURL, "?"); ok {
			m[base] = r.RepositoryID
		}
	}
	return m
}

func (s *Server) lookupKnownURLs(dependents []db.Dependent) map[string]uint {
	m := map[string]uint{}
	if len(dependents) == 0 {
		return m
	}
	urls := make([]string, 0, len(dependents))
	for _, d := range dependents {
		if d.RepositoryURL != "" {
			urls = append(urls, d.RepositoryURL)
		}
	}
	if len(urls) == 0 {
		return m
	}
	var repos []db.Repository
	s.DB.Select("id", "url").Where("url IN ?", urls).Find(&repos)
	for _, r := range repos {
		m[r.URL] = r.ID
	}
	return m
}

func humanDuration(d time.Duration) string {
	const (
		minPerHour = 60
		hourPerDay = 24
		day        = hourPerDay * time.Hour
	)
	switch {
	case d < time.Second:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < day:
		h := int(d.Hours())
		m := int(d.Minutes()) % minPerHour
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%dm", h, m)
	default:
		return fmt.Sprintf("%dd", int(d.Hours())/hourPerDay)
	}
}

const pctScale = 100

func formatPct(v float64) string { return fmt.Sprintf("%.0f%%", v*pctScale) }

// formatUSD renders a dollar amount with enough precision that the cheap
// metadata-style scans (fractions of a cent) don't all read as $0.00,
// while keeping deep-dive runs at the two decimal places people expect.
func formatUSD(v float64) string {
	const smallDollar = 0.10
	if v > 0 && v < smallDollar {
		return fmt.Sprintf("$%.4f", v)
	}
	return fmt.Sprintf("$%.2f", v)
}

// cspPolicy blocks inline scripts (the XSS mitigation that motivated this
// header) and locks down loading to same-origin resources. 'unsafe-inline' is
// kept for styles because tailwindcss-browser injects style tags at runtime.
const cspPolicy = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self' data:; " +
	"connect-src 'self'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'; " +
	"object-src 'none'"

// allowedHost reports whether the request Host is the loopback name or address
// the web server is bound to, or one of AllowedHosts. Extracted from
// securityHeaders so a route can distinguish "a caller on the host, no
// credential needed" from "a caller that cannot satisfy the host check and
// must authenticate instead"; see openAPISpecHandler.
func (s *Server) allowedHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "127.0.0.1" || host == "localhost" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return slices.ContainsFunc(s.AllowedHosts, func(a string) bool {
		if ip != nil {
			return ip.Equal(net.ParseIP(a))
		}
		return strings.EqualFold(a, host)
	})
}

// securityHeaders enforces T3 mitigations: host header check to prevent DNS
// rebinding, Sec-Fetch-Site check on POST to prevent cross-origin CSRF, and
// a CSP that prevents stored XSS in any rendered content from executing JS.
func (s *Server) securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", cspPolicy)
		if !s.allowedHost(r.Host) {
			http.Error(w, "forbidden: invalid host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			fetchSite := r.Header.Get("Sec-Fetch-Site")
			// "same-site" covers another port on localhost or a sibling of an
			// allowed_hosts name, and the SameSite=Strict operator cookie travels
			// with it.
			if fetchSite == "cross-site" || fetchSite == "same-site" {
				http.Error(w, "forbidden: "+fetchSite+" POST", http.StatusForbidden)
				return
			}
			// Browsers send Sec-Fetch-Site only to HTTPS and loopback origins, so a
			// plain-HTTP allowed_hosts name gets a browser POST without it, while
			// curl and bearer clients send neither header.
			if origin := r.Header.Get("Origin"); fetchSite == "" && origin != "" {
				if u, err := url.Parse(origin); err != nil || !strings.EqualFold(u.Host, r.Host) {
					http.Error(w, "forbidden: cross-origin POST", http.StatusForbidden)
					return
				}
			}
		}
		h.ServeHTTP(w, r)
	})
}

func logRequests(log *slog.Logger, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h.ServeHTTP(w, r)
		log.Info("http", "method", r.Method, "path", r.URL.Path, "dur", time.Since(start).Round(time.Millisecond))
	})
}
