// Package worker provides a ContainerRunner that executes claude in an ephemeral
// container via a container runtime (docker, podman, or Apple's container).
// Used when a runtime is available on the host; falls back to LocalClaude
// otherwise. The scrutineer process runs on the host (not containerised) and
// calls the runtime directly -- no socket mounting needed (T12). Rootless podman
// is supported, which keeps runtime access non-root-equivalent (see
// threatmodel.md T12).
package worker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/alpha-omega-security/harness"

	"scrutineer/internal/egressgrant"
)

const DefaultRunnerImage = "ghcr.io/alpha-omega-security/scrutineer-runner:latest"

// ContainerRunner launches claude inside an ephemeral container with the scan
// workspace (clone + staged skill + output file) mounted at /work. It drives
// docker, podman, or Apple's container (selected via the Runtime field) and
// implements SkillRunner.
type ContainerRunner struct {
	Image  string
	Effort string
	// Harness is the agent CLI exec'd inside the container. nil means
	// claude-code (the historical default), so a bare ContainerRunner{}
	// keeps working and no caller needs to set it until a second harness
	// exists.
	Harness       Harness
	ProxyURL      string // http://user:token@host-or-gateway:port; "" disables egress
	FullClone     bool
	MaxTurns      int
	ModelBaseURL  string // model-API base URL override; the active harness decides how to pass it
	HostGatewayIP string // Docker/Podman IPv4 address for --add-host; falls back to "host-gateway"
	// ProfilesDir is the host directory containing docker/profiles/<name>/
	// Dockerfile entries. When empty, profile resolution is skipped and
	// every scan runs in the default Image.
	ProfilesDir string
	// Hardened toggles the strict sandbox: rootfs is mounted read-only,
	// no-new-privileges is set on the container where the runtime supports it
	// (Apple's CLI does not expose it, so its per-container VM substitutes), and
	// the runner creates a per-scan --internal network so the only egress path
	// is the selected proxy and concurrent scans cannot reach each other.
	// Profile images must work with a read-only rootfs when this is
	// enabled (writable paths beyond /work and /tmp will fail).
	Hardened bool
	// HardenedRuntimeOnly applies the non-network half of --hardened -- a
	// read-only rootfs, no-new-privileges, and the post-clone workspace cap --
	// WITHOUT the per-scan --internal network. This is the fallback when a host
	// cannot support the sidecar needed for full --hardened. The always-on
	// baseline (--cap-drop ALL, the /tmp tmpfs, --user except on Windows) applies
	// regardless of this field. --hardened already implies all of these. The
	// read-only rootfs can break
	// custom profile images that write outside /work and /tmp.
	HardenedRuntimeOnly bool
	// Runtime selects the OCI engine (docker, podman, or Apple's container) and
	// carries the rootless flag that gates --userns=keep-id. The zero value is
	// docker, so a bare ContainerRunner{} keeps shelling out to "docker".
	Runtime ContainerRuntime
	// SELinuxRelabel, when true, appends the ":z" relabel option to every host
	// bind mount (/work, /harness-state, /src) so the container can access them
	// on an SELinux-enabled host. Without it, container_t is denied the host
	// labels and every scan fails with EACCES on the clone and output. Resolved
	// once at startup from the --selinux switch (auto/on/off); see bindMount for
	// the ":z" vs ":Z" rationale and container.ResolveSELinuxRelabel for the
	// gating. The zero value is false, so docker on a non-SELinux host stays
	// byte-for-byte unchanged.
	SELinuxRelabel bool
	// Egress, when set, routes a hardened scan's egress through a proxy sidecar
	// container instead of the in-process host proxy. The zero value keeps the
	// host-proxy path. See usesEgressSidecar.
	Egress EgressSidecarConfig
	// ProviderProxy contains the base allowlist and host endpoint used to start
	// a short-lived in-process proxy for one configured OpenCode provider. The
	// process-wide proxy never receives provider-specific hosts.
	ProviderProxy ScopedEgressProxyConfig
	// EgressPolicies are the per-skill egress grants, keyed by skill name.
	// They come from operator config only and apply under --hardened.
	EgressPolicies map[string][]EgressGrant
	// ScanEgressPolicies are the named per-scan egress grants an operator can
	// attach to one scan, keyed by policy name. SkillJob.EgressPolicy selects
	// one and its grants are added to the skill's own.
	ScanEgressPolicies map[string][]EgressGrant
	// PackageEnv is KEY=VALUE package manager settings from
	// package_repositories, applied to every scan container.
	PackageEnv []string
	// PackageConfigDir is a host directory of package manager config files
	// written from package_repositories. It is mounted read-only at
	// PackageConfigMountDir in every scan container. Empty means no mount.
	PackageConfigDir string
	// MavenRepository is the package_repositories maven URL, mirrored for
	// central in the per-scan Maven settings. Empty means no mirror.
	MavenRepository string
	// ScanConfigRoot is a host directory under which each scan gets a private
	// directory of generated config files, mounted read-only at
	// ScanConfigMountDir and removed when the scan ends. Empty uses the system
	// temp directory.
	ScanConfigRoot string
	// scanConfigDir is this scan's generated config directory, set by
	// prepareScanConfig. Empty means nothing is mounted at ScanConfigMountDir.
	scanConfigDir string
	// OpencodeProviders contains provider-scoped images, credentials, state,
	// config, and egress resolved from the operator's YAML configuration.
	OpencodeProviders map[string]OpencodeProviderConfig
	// OpencodeReadiness caches successful provider/model catalog probes.
	OpencodeReadiness *OpencodeReadinessCache
	// CodexAccountAuth is a file-backed ChatGPT login shared by Codex scans.
	// Its semaphore serializes Codex execution because the CLI can rotate
	// auth.json.
	CodexAccountAuth *CodexAccountAuth
	// CodexCyberAccessProgram, when set, is passed to every codex exec as
	// --cyber-access-program (the Responses API's access_programs.cyber).
	// Ignored by non-codex harnesses.
	CodexCyberAccessProgram string
	// ModelProxy, when set, keeps ANTHROPIC_API_KEY on the host. Each RunSkill
	// issues a scan token the container presents to ModelProxyURL instead.
	ModelProxy *ModelProxy
	// ModelProxyURL is the base URL containers use to reach ModelProxy through
	// the egress proxy.
	ModelProxyURL string
	// modelProxyToken is this scan's proxy token, set by issueModelProxyToken
	// and threaded into the container's ANTHROPIC_API_KEY by containerProcessEnv.
	modelProxyToken string
	// detectProfile lets tests stub profile auto-detection without a container
	// runtime. nil means DetectProfile.
	detectProfile func(ctx context.Context, rt ContainerRuntime, runnerImage, srcDir string, relabel bool) Profile
}

// EgressSidecarConfig carries what setupHardenedNetwork needs to launch the
// egress proxy as a sidecar container. The zero value disables the sidecar.
type EgressSidecarConfig struct {
	// Token is the Proxy-Authorization secret; the same value is embedded in the
	// scan's HTTPS_PROXY URL so the scan can authenticate to the sidecar.
	Token string
	// Allow is the egress allowlist handed to the sidecar (the same list the
	// host proxy would enforce, so the allowlist has a single source of truth).
	Allow []string
	// APIPort is the host skill API port; the sidecar restricts the host alias
	// to it, matching the host proxy's APIPort.
	APIPort string
	// HostPorts are additional ports on the host alias the sidecar permits.
	// configureOpencodeProviderEgress fills it from a provider's host_port so
	// a host-local model server on the host loopback is reachable.
	HostPorts []string
	// GatewayIP is the default-network host-gateway IPv4 the sidecar dials to
	// reach the host skill API. Required: an empty value means the sidecar
	// cannot reach the host, so setupHardenedNetwork fails the scan closed.
	GatewayIP string
	// Grants are the per-skill egress grants for this scan. The sidecar reaches
	// each granted host on its declared ports only. Set per scan by
	// applyEgressPolicy on a copy of the runner, never on the shared config.
	Grants []EgressGrant
}

// ScopedEgressProxyConfig is the non-secret startup information needed to
// create a provider-scoped host proxy. Each scan gets a fresh token and
// listener, which are closed when the scan finishes.
type ScopedEgressProxyConfig struct {
	Allow         []string
	APIPort       string
	APIHosts      []string
	ContainerHost string
	Log           *slog.Logger
}

// hardenedNetworkPrefix is the common prefix used to name the per-scan
// --internal networks. SweepOrphanHardenedNetworks relies on it
// to identify residue from crashed scrutineer processes.
const hardenedNetworkPrefix = "scrutineer-hardened-"

// hardenedNetworkName returns the network name dedicated to a
// single hardened job. Uniqueness per job is the whole isolation
// property: two jobs must never produce the same name.
func hardenedNetworkName(key string) string {
	return hardenedNetworkPrefix + key
}

// proxySidecarPrefix names the per-scan egress proxy sidecar containers.
// SweepOrphanProxySidecars relies on it to find residue from crashed
// scrutineer processes, mirroring hardenedNetworkPrefix for the networks.
const proxySidecarPrefix = "scrutineer-proxy-"

// proxySidecarPort is the fixed port the egress proxy sidecar listens on inside
// its own network namespace, bound to its --internal address only (see
// SidecarListenFirstIface). It does not collide with anything: each sidecar is
// alone in its container, and the scan reaches it by its --internal IP (e.g.
// 10.89.1.2:3128), not on a shared host port.
const proxySidecarPort = "3128"

// proxySidecarReadyTimeout bounds how long verifyHardenedNetwork waits for the
// sidecar to become reachable. The sidecar holds its listener until it confirms
// it can reach the host skill API (up to its own readiness timeout), so this
// must exceed that; on expiry the scan is refused (fail closed).
const proxySidecarReadyTimeout = 30 * time.Second

// proxySidecarReadyPoll is the gap between sidecar-reachability probes while
// waiting for it to come up.
const proxySidecarReadyPoll = 1 * time.Second

// proxySidecarName returns the container name for a single hardened job's
// egress proxy sidecar. Uniqueness per job keeps concurrent jobs' sidecars and
// the networks they pin from colliding.
func proxySidecarName(key string) string {
	return proxySidecarPrefix + key
}

// usesEgressSidecar reports whether this scan routes egress through a proxy
// sidecar container instead of the in-process host proxy. Docker Desktop and
// rootless podman cannot reach the host proxy across an internal network, so
// the proxy must run on the scan's network. Docker Engine, rootful podman, and
// Apple keep the host-proxy path.
func (d ContainerRunner) usesEgressSidecar() bool {
	return d.Hardened && d.Runtime.NeedsEgressSidecar()
}

func (d ContainerRunner) image() string {
	if d.Image != "" {
		return d.Image
	}
	return DefaultRunnerImage
}

// redactURLUserinfo strips embedded credentials from a URL before logging.
// Anthropic-compatible base URLs sometimes carry a token in userinfo
// (https://user:tok@proxy/...); we still want to surface that auth was
// configured, so the username is replaced with "REDACTED" rather than
// dropped entirely. Inputs that fail to parse as URLs or that carry no
// userinfo round-trip unchanged.
func redactURLUserinfo(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("REDACTED")
	return u.String()
}

// proxyURLWithHost rewrites the host of a proxy URL, keeping its scheme, the
// proxy-token userinfo, and port. Apple --hardened scans reach the host proxy
// through the per-scan --internal network's gateway rather than the default
// network's, and Apple has no --add-host alias to repoint, so the gateway IP is
// baked into the proxy env here. Returns the input unchanged if it does not
// parse.
func proxyURLWithHost(proxyURL, host string) string {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return proxyURL
	}
	u.Host = net.JoinHostPort(host, u.Port())
	return u.String()
}

// HardenedWorkspaceCapBytes caps the per-scan workspace footprint that the
// hardening modes (--hardened and --hardened-runtime-only) tolerate after
// clone completes. This is a post-clone check, not a clone-time bound: a clone
// that already exceeds disk capacity fails earlier on its own, so this cap is
// what hardening will agree to scan, not a guarantee against disk fill during
// clone (use OS-level disk quotas for that). It is a pure host-side size check
// with no container/network/rootless dependency, which is why it applies under
// --hardened-runtime-only too. 2 GiB leaves room for genuinely large
// legitimate repos.
const HardenedWorkspaceCapBytes int64 = 2 << 30

type containerRunErrorState struct {
	accountText  string
	providerText string
	rateLimit    *RateLimitInfo
}

func (s *containerRunErrorState) observe(event Event, h Harness, opencodeProviderID string) {
	s.accountText = preferAccountErrText(s.accountText, h.AccountErrorText(accountErrorSource(event)))
	if opencodeProviderID != "" && event.Kind == KindError && event.Text != "hit max turns" {
		s.providerText = event.Text
	}
	if event.Kind == KindRateLimit && event.RateLimit != nil {
		s.rateLimit = preferRateLimitReset(s.rateLimit, event.RateLimit)
	}
}

func (s containerRunErrorState) failure(provider opencodeProvider, runtimeName string, waitErr error) error {
	if s.accountText != "" {
		return &AccountError{Detail: s.accountText, ResetAt: resumableReset(s.accountText, s.rateLimit)}
	}
	if s.providerText != "" {
		return classifyOpencodeProviderRunError(provider, s.providerText, waitErr)
	}
	return fmt.Errorf("%s exited: %w", runtimeName, waitErr)
}

// prepareExecution runs RunSkill's setup steps that each carry their own
// cleanup (the OpenCode provider proxy, the skill's egress policy and, when
// configured, the model proxy token) then merges them into a single cleanup
// func that releases them in reverse order. Split out of RunSkill so its own
// top level only threads through one setup call and one error check for all
// of them, keeping RunSkill's cognitive complexity down as these toggles
// accumulate.
func (d ContainerRunner) prepareExecution(ctx context.Context, sj SkillJob, emit func(Event)) (ContainerRunner, opencodeProvider, SkillResult, func(), error) {
	noop := func() {}
	// With an egress policy, applyEgressPolicy starts the single scoped proxy,
	// so the OpenCode step only widens the allowlists.
	d, provider, result, cleanupProviderProxy, err := d.prepareOpencodeExecution(ctx, sj.Model, d.hasEgressPolicy(sj))
	if err != nil {
		return d, provider, result, noop, err
	}
	d, cleanupPolicy, err := d.applyEgressPolicy(sj, emit)
	if err != nil {
		cleanupProviderProxy()
		return d, provider, result, noop, err
	}
	d, revokeModelToken, err := d.issueModelProxyToken(ctx)
	if err != nil {
		cleanupPolicy()
		cleanupProviderProxy()
		return d, provider, result, noop, err
	}
	return d, provider, result, func() {
		revokeModelToken()
		cleanupPolicy()
		cleanupProviderProxy()
	}, nil
}

// RunSkill runs a skill inside an ephemeral container. The whole workspace
// (clone + staged .claude/skills + context.json + output) is mounted at
// /work read-write so claude can read the skill files and write its output.
// Egress is routed through scrutineer's allowlisting proxy on the host;
// see EgressProxy. tmpfs/cap-drop rules mirror the local runner's intent.
func (d ContainerRunner) RunSkill(ctx context.Context, sj SkillJob, emit func(Event)) (SkillResult, error) {
	stableProxy := d.ProxyURL
	if HarnessName(d.harness()) == "codex" && d.CodexAccountAuth != nil && sj.StateDir == "" {
		return SkillResult{}, errors.New("codex account auth requires a per-job state directory")
	}

	d, provider, result, cleanupExecution, err := d.prepareExecution(ctx, sj, emit)
	if err != nil {
		return result, err
	}
	defer cleanupExecution()
	h := d.harness()
	result.RunnerImage = d.image()
	result.RunnerImageDigest = runnerImageContentDigest(ctx, d.Runtime, d.image())

	var src string
	if sj.SrcReady {
		src = filepath.Join(sj.WorkRoot, "src")
	} else {
		var err error
		src, err = ensureClone(ctx, sj.Repo, sj.WorkRoot, d.FullClone, sj.Ref, emit)
		if err != nil {
			return result, err
		}
	}
	if err := d.checkHardenedWorkspace(sj.WorkRoot); err != nil {
		return result, err
	}
	commit := gitHead(src)
	result.Commit = commit
	work := sj.WorkRoot
	absWork, _ := filepath.Abs(work)

	// image is the runner side image: it runs the harness state prep, the
	// provider readiness probes, the network verification and the version
	// probe, none of which the maintainer's image is guaranteed to support.
	// scanImage is the only one that runs the agent itself.
	profile, image, scanImage, err := d.resolveScanImages(ctx, sj, src, emit)
	result.Profile = profile
	if err != nil {
		return result, err
	}
	// A profile build pulls the registry runner, so its CLI can be newer than
	// the local base image's.
	digest := result.RunnerImageDigest
	if image != d.image() {
		digest = runnerImageContentDigest(ctx, d.Runtime, image)
	}
	result.BackendVersion = backendVersion(ctx, d.Runtime, image, digest, h.Binary())
	d.injectProfileGuide(profile, absWork, emit)

	hnet, cleanupNetwork, err := d.setupHardenedNetwork(sj, image)
	if err != nil {
		return result, err
	}
	// Capture the sidecar's egress decisions (allowlist denials) into the scan
	// record before teardown removes the ephemeral sidecar.
	defer d.teardownHardenedScan(sj, hnet, cleanupNetwork, emit)

	d, cleanupScanConfig, err := d.prepareScanConfig(hnet)
	if err != nil {
		return result, err
	}
	defer cleanupScanConfig()

	var outPath string
	if sj.OutputFile != "" {
		outPath = filepath.Join(work, sj.OutputFile)
		sj.clearStaleOutput(outPath)
	}

	absConfig, err := d.prepareHarnessState(ctx, sj.StateDir, provider, absWork, image, hnet)
	if err != nil {
		return result, err
	}
	runBase := d.buildRunArgsForProvider(absWork, scanImage, hnet, absConfig, provider, "/work")
	unlockCodexAuth := func() {}
	if HarnessName(h) == "codex" {
		unlockCodexAuth, err = d.CodexAccountAuth.acquire(ctx)
		if err != nil {
			return result, fmt.Errorf("acquire codex account credential: %w", err)
		}
	}
	defer unlockCodexAuth()

	probeBase := append([]string{runtimeBin(d.Runtime)}, d.buildContainerBaseArgs(absWork, hnet, "/work")...)
	probeBase = append(probeBase, "--", scanImage)
	if err := sj.checkCapabilities(ctx, probeBase, d.ProxyURL != "" || hnet.proxyEndpoint != "", emit); err != nil {
		return result, err
	}
	if err := d.checkBackendPreflight(ctx, sj, scanImage, hnet, provider, stableProxy); err != nil {
		return result, err
	}

	emit(Event{Kind: KindText, Text: d.runLogLine(scanImage, sj.Name)})

	runErrors := containerRunErrorState{}
	wrappedEmit := func(e Event) {
		runErrors.observe(e, h, provider.ID)
		emit(e)
	}
	run := func(ctx context.Context, j harness.Job, emit func(Event)) error {
		return d.runContainerOnce(ctx, runBase, d.agentArgv(j), d.containerProcessEnv(provider.Env), emit)
	}
	session, waitErr := harness.RunSession(ctx, run, d.harnessJob(sj), wrappedEmit)

	res := result
	res.SessionID = session.ID
	if outPath != "" {
		res.Report = readCappedReport(outPath, emit)
	}
	if waitErr != nil {
		if session.MaxTurns {
			return res, &MaxTurnsReachedError{}
		}
		return res, runErrors.failure(provider, runtimeBin(d.Runtime), waitErr)
	}
	return res, nil
}

// resolveScanImages returns the profile name, the runner side image and the
// image the agent's container runs. A job with Image set runs in it and skips
// profile resolution, since the image is not a runner profile. Otherwise both
// images are the resolved profile image.
func (d ContainerRunner) resolveScanImages(ctx context.Context, sj SkillJob, src string, emit func(Event)) (profile, image, scanImage string, err error) {
	if sj.Image != "" {
		return ossScannerProfile, d.image(), sj.Image, nil
	}
	profile, image, err = d.resolveSkillProfile(ctx, sj, src, emit)
	return profile, image, image, err
}

// runLogLine builds RunSkill's announcement line for a scan: the runtime
// invocation plus, when set, the redacted model base URL and whether a model
// proxy is in play. Split out so its own branches (currently two, more as
// toggles accumulate) don't count against RunSkill's cognitive complexity.
func (d ContainerRunner) runLogLine(image, skillName string) string {
	line := "$ " + runtimeBin(d.Runtime) + " run --rm " + image + " <skill:" + skillName + ">"
	if d.ModelBaseURL != "" {
		line += " [MODEL_BASE_URL=" + redactURLUserinfo(d.ModelBaseURL) + "]"
	}
	if d.ModelProxy != nil {
		line += " [model proxy]"
	}
	return line
}

// runContainerOnce launches one container, appending the in-container agent
// command argv to runBase, streaming its output through emit, and returns the
// wait error.
func (d ContainerRunner) runContainerOnce(ctx context.Context, runBase, argv []string, processEnv map[string]string, emit func(Event)) error {
	h := d.harness()
	runArgs := append(append([]string{}, runBase...), argv...)
	// Killing the runtime CLI on cancellation leaves a --rm container running,
	// so the scan container is named and force-removed once this run ends.
	name := "scrutineer-scan-" + randomProbeID()
	if delimiter := slices.Index(runArgs, "--"); delimiter >= 0 {
		runArgs = slices.Insert(runArgs, delimiter, "--name", name)
	}

	cmd := exec.CommandContext(ctx, runtimeBin(d.Runtime), runArgs...)
	cmd.Env = environmentWith(os.Environ(), processEnv)
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), backendProbeCleanupTimeout)
		defer cancel()
		rm := exec.CommandContext(cleanupCtx, runtimeBin(d.Runtime), "rm", "--force", name)
		rm.Env = cmd.Env
		_ = rm.Run()
	}()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	terminate, err := startSupervised(cmd)
	if err != nil {
		return fmt.Errorf("start container: %w", err)
	}
	defer terminate()

	h.ParseStream(stdout, emit)
	return cmd.Wait()
}

// buildRunArgsForProvider assembles the container run flags for a skill invocation.
// Returns the args up to and including the image name; the caller appends
// the in-container command. Split out of RunSkill to keep its cognitive
// complexity manageable as new toggles (hardened mode, proxy, profiles)
// accumulate.
func (d ContainerRunner) buildRunArgsForProvider(absWork, image string, hnet hardenedNet, harnessStateDir string, provider opencodeProvider, workdir string) []string {
	args := d.buildContainerBaseArgs(absWork, hnet, workdir)
	// Agent credentials and resumable state are deliberately absent from probes.
	args = append(args, d.harnessEnvArgs(provider)...)
	keys := make([]string, 0, len(provider.Env))
	for key := range provider.Env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		args = append(args, "-e", key)
	}
	if harnessStateDir != "" {
		args = append(args, "-v", bindMount(harnessStateDir, "/harness-state", d.SELinuxRelabel))
		for _, e := range d.harness().StateEnv("/harness-state") {
			args = append(args, "-e", e)
		}
		args = d.appendCodexAccountAuthArgs(args)
	}
	if HarnessName(d.harness()) == "opencode" {
		args = d.appendOpencodeStateArgs(args, harnessStateDir, provider)
	}
	return append(args, "--", image)
}

// harnessEnvArgs returns the -e flags for the active harness's own env
// (Harness.Env), skipping an OpenCode-inherited credential when a provider is
// configured. When a ModelProxy is set, the claude credential and base-url
// keys are skipped entirely and replaced with the proxy's own base URL plus a
// bare ANTHROPIC_API_KEY passthrough; containerProcessEnv is what fills that
// passthrough with the scan's proxy token instead of the host's real key.
func (d ContainerRunner) harnessEnvArgs(provider opencodeProvider) []string {
	var args []string
	for _, e := range d.harness().Env(d.ModelBaseURL) {
		if provider.Configured && opencodeInheritedCredential(e) {
			continue
		}
		if d.ModelProxy != nil && modelProxyStripsKey(e) {
			continue
		}
		args = append(args, "-e", e)
	}
	if d.ModelProxy != nil {
		args = append(args, "-e", "ANTHROPIC_BASE_URL="+d.ModelProxyURL, "-e", "ANTHROPIC_API_KEY")
	}
	return args
}

// modelProxyCredentialEnv lists the claude credential and base-url env keys a
// model-proxy scan must never receive from the harness's own Env():
// harnessEnvArgs substitutes its own ANTHROPIC_BASE_URL and a bare
// ANTHROPIC_API_KEY. CLAUDE_CODE_OAUTH_TOKEN and ANTHROPIC_AUTH_TOKEN have no
// substitute because account/OAuth auth is out of scope for -model-proxy.
var modelProxyCredentialEnv = []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"}

// modelProxyStripsKey reports whether entry (a bare "KEY" or "KEY=VALUE"
// harness env assignment) names a credential model-proxy mode withholds.
func modelProxyStripsKey(entry string) bool {
	key, _, _ := strings.Cut(entry, "=")
	return slices.Contains(modelProxyCredentialEnv, key)
}

// issueModelProxyToken issues this scan's short-lived proxy token when a
// ModelProxy is configured; the returned ContainerRunner carries the token,
// and the caller must defer the revoke func so the token stops working the
// moment the scan ends. Without a ModelProxy this is a no-op passthrough. With
// one but no ModelProxyURL to reach it through, the scan is refused rather
// than silently handing the container the real key.
func (d ContainerRunner) issueModelProxyToken(ctx context.Context) (ContainerRunner, func(), error) {
	noop := func() {}
	if d.ModelProxy == nil {
		return d, noop, nil
	}
	if d.ModelProxyURL == "" {
		return d, noop, errors.New("model proxy is configured but ModelProxyURL is empty; refusing to run without a way to reach it")
	}
	var expires time.Time
	if deadline, ok := ctx.Deadline(); ok {
		expires = deadline
	}
	token, revoke := d.ModelProxy.Issue(expires)
	d.modelProxyToken = token
	return d, revoke, nil
}

// containerProcessEnv is the map runContainerOnce, the backend preflight probe
// and the OpenCode readiness probe merge onto os.Environ() before starting
// the runtime process. In model-proxy mode this is what stops the
// runtime CLI copying the host's real ANTHROPIC_API_KEY into the bare
// "-e ANTHROPIC_API_KEY" harnessEnvArgs appended: the override replaces it
// with this scan's proxy token, or "" when none was issued, which fails
// closed instead of falling back to the host key.
func (d ContainerRunner) containerProcessEnv(providerEnv map[string]string) map[string]string {
	if d.ModelProxy == nil {
		return providerEnv
	}
	env := make(map[string]string, len(providerEnv)+1)
	for k, v := range providerEnv {
		env[k] = v
	}
	env["ANTHROPIC_API_KEY"] = d.modelProxyToken
	return env
}

// buildContainerBaseArgs shares isolation, workspace, and network policy without
// passing model credentials or mounting the agent's authentication/session store.
func (d ContainerRunner) buildContainerBaseArgs(absWork string, hnet hardenedNet, workdir string) []string {
	gwTarget := "host-gateway"
	if d.Hardened {
		// setupHardenedNetwork resolved the gateway once against this per-scan
		// network and passed it in (no re-probe here, so this stays a pure
		// function). An empty result falls through to the literal host-gateway
		// alias.
		if hnet.gatewayIP != "" {
			gwTarget = hnet.gatewayIP
		}
	} else if d.HostGatewayIP != "" {
		gwTarget = d.HostGatewayIP
	}
	args := runtimeRunArgs(d.Runtime,
		"--rm",
		"--cap-drop", "ALL",
	)
	args = append(args, containerUserArgs()...)
	args = append(args,
		"-e", "HOME=/tmp",
		"-e", "SEMGREP_SEND_METRICS=off",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
		"-v", bindMount(absWork, "/work", d.SELinuxRelabel),
		"-w", workdir,
	)
	for _, entry := range d.PackageEnv {
		args = append(args, "-e", entry)
	}
	if d.PackageConfigDir != "" {
		args = append(args, "-v", bindMount(d.PackageConfigDir, PackageConfigMountDir, d.SELinuxRelabel, "ro"))
	}
	if d.scanConfigDir != "" {
		args = append(args,
			"-v", bindMount(d.scanConfigDir, ScanConfigMountDir, d.SELinuxRelabel, "ro"),
			"-e", "MAVEN_ARGS=--global-settings "+ScanConfigMountDir+"/"+mavenSettingsPath,
		)
	}
	if supportsHostGatewayAddHost(d.Runtime) {
		args = append(args, "--add-host", HostGatewayAlias+":"+gwTarget)
	}
	if d.Runtime.NeedsKeepID() {
		// Rootless podman remaps --user uid:gid through /etc/subuid, so writes
		// to the bind mounts (/work output and the /harness-state resume store)
		// would land owned by a subordinate uid. keep-id maps the container
		// user back to the invoking host uid so output stays host-owned.
		args = append(args, "--userns=keep-id")
	}
	if d.Hardened || d.HardenedRuntimeOnly {
		// Read-only rootfs + no-new-privileges close the residual paths a
		// hostile skill could use to escalate inside the container. /work
		// stays writable (skill output) and /tmp is the tmpfs declared above
		// with HOME=/tmp redirecting claude session storage. These options have
		// no network dependency, so --hardened-runtime-only can apply them
		// without the verified network path. --cap-drop ALL and, except on
		// Windows, the non-root --user are already set in every mode.
		args = append(args,
			"--read-only",
		)
		if supportsNoNewPrivileges(d.Runtime) {
			args = append(args, "--security-opt", "no-new-privileges")
		}
	}
	if d.Hardened {
		// The per-scan --internal network is the egress-enforcement half of
		// --hardened. --hardened-runtime-only deliberately omits it for hosts
		// where the verified network path is unavailable.
		args = append(args, "--network", hnet.name)
	}
	proxyURL := d.scanProxyURL(hnet)
	if proxyURL != "" {
		// Set both cases. Podman normally inherits both variants from its
		// host, and curl prefers lowercase https_proxy over HTTPS_PROXY.
		// runtimeRunArgs disables that Podman inheritance, while these explicit
		// assignments also override image-provided proxy variables on every
		// supported runtime.
		for _, key := range []string{
			"HTTPS_PROXY", "https_proxy",
			"HTTP_PROXY", "http_proxy",
			"ALL_PROXY", "all_proxy",
		} {
			args = append(args, "-e", key+"="+proxyURL)
		}
		args = append(args, "-e", "NO_PROXY=", "-e", "no_proxy=")
	} else if !d.Hardened {
		args = append(args, "--network", "none")
	}
	return args
}

// scanProxyURL is the egress proxy URL this scan's container uses: the
// sidecar's endpoint when there is one, the Apple per-scan gateway under
// --hardened, otherwise d.ProxyURL. "" means the scan has no egress proxy.
func (d ContainerRunner) scanProxyURL(hnet hardenedNet) string {
	// In sidecar mode the proxy is a per-scan container reached by name on the
	// --internal network, so the proxy URL is built per scan from the sidecar's
	// endpoint rather than the process-wide host-proxy URL.
	proxyURL := d.ProxyURL
	if hnet.proxyEndpoint != "" {
		proxyURL = ProxyURLForEndpoint(d.Egress.Token, hnet.proxyEndpoint)
	}
	// Apple has no --add-host, so the proxy env must name the per-scan
	// gateway directly. Under --hardened the runner attaches to its own
	// --internal network, whose gateway differs from the default network the
	// startup ProxyURL was built for, so rewrite the host to this scan's
	// gateway. docker/podman instead keep a constant host.docker.internal
	// that --add-host repoints per scan.
	if d.Runtime.Bin == runtimeApple && d.Hardened && hnet.gatewayIP != "" {
		proxyURL = proxyURLWithHost(d.ProxyURL, hnet.gatewayIP)
	}
	return proxyURL
}

func (d ContainerRunner) appendCodexAccountAuthArgs(args []string) []string {
	if HarnessName(d.harness()) != "codex" || d.CodexAccountAuth == nil {
		return args
	}
	// Mount only the rotating account credential into this scan's private
	// CODEX_HOME. The pinned Codex release rewrites auth.json in place, so a
	// read-write mount preserves refreshes without exposing one scan's sessions
	// or history to another scan.
	return append(args, "-v", bindMount(d.CodexAccountAuth.Path, "/harness-state/auth.json", d.SELinuxRelabel))
}

func opencodeInheritedCredential(env string) bool {
	key, _, _ := strings.Cut(env, "=")
	switch key {
	case "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENCODE_CONFIG_CONTENT", "OPENCODE_AUTH_CONTENT":
		return true
	default:
		return false
	}
}

// resolveProfile picks the runner image for this scan. When requested
// is non-empty, the operator's choice wins (and "default" forces the
// default image); when empty, scrutineer probes the clone with `brief`
// to auto-select. Any failure along the way falls back to the default
// image with a log line so a missing profile never blocks a scan.
func (d ContainerRunner) resolveProfile(ctx context.Context, requested, src, subPath string, emit func(Event)) (string, string) {
	defaultImg := d.image()
	if d.ProfilesDir == "" {
		return "", defaultImg
	}
	var p Profile
	if requested != "" {
		if requested == "default" {
			return "", defaultImg
		}
		p = ProfileByName(requested)
		if p.IsDefault() {
			emit(Event{Kind: KindText, Text: "profile: unknown " + requested + ", using default"})
			return "", defaultImg
		}
	} else {
		srcDir, err := detectionSrcDir(src, subPath)
		if err != nil {
			emit(Event{Kind: KindText, Text: "profile: " + err.Error() + "; using default"})
			return "", defaultImg
		}
		detect := d.detectProfile
		if detect == nil {
			detect = DetectProfile
		}
		p = detect(ctx, d.Runtime, defaultImg, srcDir, d.SELinuxRelabel)
		if p.IsDefault() {
			return "", defaultImg
		}
	}
	img, err := p.EnsureImage(ctx, d.Runtime, d.ProfilesDir, defaultImg, emit)
	// On a build failure, degrade along the FallbackProfile chain before giving
	// up: a native profile that can't be built (runner base unreachable, ASan
	// compile broke) should still run under its related base profile — whose
	// PROFILE.md carries the "native extensions — escalate, do not skip" note —
	// rather than the guide-less default runner, which silently under-covers.
	// tried makes the loop terminate regardless of the registry data:
	// TestBuiltinProfiles_registrySanity keeps the chain acyclic, but a repeat
	// here would otherwise spin forever since every profile in a cycle keeps
	// failing to build.
	tried := map[string]bool{p.Name: true}
	for err != nil && p.FallbackProfile != "" {
		fb := ProfileByName(p.FallbackProfile)
		if fb.IsDefault() {
			break // unknown fallback name; TestBuiltinProfiles_registrySanity guards this
		}
		if tried[fb.Name] {
			break // FallbackProfile cycle; registry-sanity guards this, but never spin
		}
		tried[fb.Name] = true
		emit(Event{Kind: KindText, Text: "profile: " + p.Name + " build failed (" + err.Error() + "), falling back to " + fb.Name})
		p = fb
		img, err = p.EnsureImage(ctx, d.Runtime, d.ProfilesDir, defaultImg, emit)
	}
	if err != nil {
		emit(Event{Kind: KindText, Text: "profile: " + p.Name + " build failed, using default: " + err.Error()})
		return "", defaultImg
	}
	emit(Event{Kind: KindText, Text: "profile: " + p.Name + " (" + img + ")"})
	return p.Name, img
}

// detectionSrcDir returns the directory profile detection bind-mounts for
// src/subPath, refusing one that a symlink would carry outside the workspace.
// The container runtime resolves the host side of a bind mount itself, so a
// repository link at the sub-path (a soft-scoped scan prunes nothing and
// checks nothing there) or one the agent planted in the checkout before a
// repair or audit run in the same workspace would otherwise mount an
// arbitrary host directory into the detection container. Links are checked
// through a root opened at the workspace, which follows them only while they
// stay inside it; a dangling link is refused the same way rather than handed
// to the runtime, which creates a missing bind source. A sub-path that plainly
// does not exist is passed on unchanged so detection degrades to the default
// profile as before.
func detectionSrcDir(src, subPath string) (string, error) {
	workspace := filepath.Dir(src)
	rel := filepath.Base(src)
	if subPath != "" {
		rel = filepath.Join(rel, subPath)
	}
	srcDir := filepath.Join(workspace, rel)
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return "", fmt.Errorf("open workspace for profile detection: %w", err)
	}
	defer func() { _ = root.Close() }()
	cur := ""
	for part := range strings.SplitSeq(filepath.ToSlash(rel), "/") {
		cur = filepath.Join(cur, part)
		info, err := root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return srcDir, nil
		}
		if err != nil {
			return "", fmt.Errorf("detection path %s: %w", srcDir, err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if info, err = root.Stat(cur); err != nil || !info.IsDir() {
			return "", fmt.Errorf("detection path %s: link %s does not resolve inside the workspace", srcDir, cur)
		}
	}
	return srcDir, nil
}

// checkHardenedWorkspace returns an error when a hardening mode is on and the
// cloned workspace exceeds HardenedWorkspaceCapBytes. It applies under both
// --hardened and --hardened-runtime-only (the cap is a host-side size check,
// not network-coupled), and is a no-op for plain default scans.
func (d ContainerRunner) checkHardenedWorkspace(workRoot string) error {
	if !d.Hardened && !d.HardenedRuntimeOnly {
		return nil
	}
	return checkWorkspaceCap(workRoot, HardenedWorkspaceCapBytes)
}

func checkWorkspaceCap(workRoot string, limit int64) error {
	size, err := dirSize(workRoot)
	if err != nil {
		return fmt.Errorf("workspace size check: %w", err)
	}
	if size > limit {
		return fmt.Errorf("workspace exceeds the %d-byte hardening cap after clone (got %d)", limit, size)
	}
	return nil
}

// injectProfileGuide copies the resolved profile's PROFILE.md into the
// workspace as CLAUDE.md so claude-code auto-loads it as project memory
// ahead of the skill prompt. A workspace copy (rather than a bind mount)
// avoids Docker Desktop's refusal to materialise a sub-path mountpoint
// inside another bind mount. No-ops when the profile has no guide;
// failures are reported via emit but never block the scan.
func (d ContainerRunner) injectProfileGuide(profile, absWork string, emit func(Event)) {
	guide := d.profileGuidePath(profile)
	if guide == "" {
		return
	}
	name := d.harness().GuideFilename()
	target := filepath.Join(absWork, name)
	data, err := os.ReadFile(guide)
	if err != nil {
		emit(Event{Kind: KindText, Text: "profile guide: read " + guide + ": " + err.Error()})
		return
	}
	if err := replaceWorkspaceFile(absWork, name, data); err != nil {
		emit(Event{Kind: KindText, Text: "profile guide: write " + target + ": " + err.Error()})
		return
	}
	emit(Event{Kind: KindText, Text: "profile guide: " + guide + " -> /work/" + name})
}

// SkillDir delegates to the harness so the worker stages SKILL.md
// where this runner's agent CLI will discover it.
func (d ContainerRunner) SkillDir(workRoot, name string) string {
	return d.harness().SkillDir(workRoot, name)
}

func (d ContainerRunner) Backend() string { return HarnessName(d.harness()) }

// harness returns the agent CLI to exec inside the container, defaulting
// to claude-code when none is set so the zero ContainerRunner{} keeps its
// historical behaviour.
func (d ContainerRunner) harness() Harness { //nolint:ireturn // nil-default accessor; the field IS the interface
	if d.Harness != nil {
		return d.Harness
	}
	return ClaudeHarness{}
}

// harnessArgv builds the in-container agent command: the backend binary plus
// the args its module derives from the resolved job.
func (d ContainerRunner) harnessArgv(sj SkillJob) []string {
	return d.agentArgv(d.harnessJob(sj))
}

// agentArgv is the backend binary plus its args for j, with runner-level
// additions the harness module does not know about (codex's
// --cyber-access-program). Every container exec path builds argv here.
func (d ContainerRunner) agentArgv(j harness.Job) []string {
	h := d.harness()
	args := h.Args(j)
	if HarnessName(h) == "codex" {
		args = withCodexCyberAccessProgram(args, d.CodexCyberAccessProgram)
	}
	return append([]string{h.Binary()}, args...)
}

// harnessJob resolves sj with the runner's defaults.
func (d ContainerRunner) harnessJob(sj SkillJob) harness.Job {
	job := sj.toJob(d.Effort, d.MaxTurns, d.ModelBaseURL)
	job.Effort = CappedEffort(d.harness(), job.Effort)
	return job
}

// profileGuidePath returns the profile's on-disk PROFILE.md if present.
// The caller mounts it at the agent's project-memory path (CLAUDE.md
// for claude-code) so it's auto-loaded before the skill prompt runs.
// The on-disk name stays agent-neutral to support a future codex runner
// reading the same file as AGENTS.md.
func (d ContainerRunner) profileGuidePath(profile string) string {
	if profile == "" || d.ProfilesDir == "" {
		return ""
	}
	guide := filepath.Join(d.ProfilesDir, profile, "PROFILE.md")
	abs, err := filepath.Abs(guide)
	if err != nil {
		return ""
	}
	if _, err := os.Stat(abs); err != nil {
		return ""
	}
	return abs
}

// ResolveHostGatewayIPv4 returns the IPv4 address that the runtime's
// host-gateway maps to on the given network. An empty network probes
// the default bridge, which is what scrutineer uses outside hardened
// mode. The hardened path passes its --internal network name so the
// resolved gateway matches the network the runner actually attaches to.
// Both docker and podman add IPv4 and IPv6 /etc/hosts entries for
// host-gateway; tools that prefer IPv6 (like Node's fetch) fail when the
// server only listens on 127.0.0.1. Using the explicit IPv4 address avoids
// the dual-stack ambiguity.
func ResolveHostGatewayIPv4(rt ContainerRuntime, image, network string) string {
	if rt.Bin == runtimeApple {
		return resolveAppleHostGatewayIPv4(rt, image, network)
	}
	args := runtimeRunArgs(rt, "--rm", "--add-host", "hgw:host-gateway")
	if network != "" {
		args = append(args, "--network", network)
	}
	args = append(args, "--entrypoint", "grep", "--", image, "hgw", "/etc/hosts")
	out, err := exec.Command(runtimeBin(rt), args...).Output()
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 1 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip != nil && ip.To4() != nil {
			return fields[0]
		}
	}
	return ""
}

func resolveAppleHostGatewayIPv4(rt ContainerRuntime, image, network string) string {
	if image == "" {
		return ""
	}
	const script = `awk '$2 == "00000000" { print $3; exit }' /proc/net/route`
	args := runtimeRunArgs(rt, "--rm")
	if network != "" {
		args = append(args, "--network", network)
	}
	args = append(args, "--entrypoint", "sh", "--", image, "-c", script)
	out, err := exec.Command(runtimeBin(rt), args...).Output()
	if err != nil {
		return ""
	}
	return routeGatewayIPv4(out)
}

func routeGatewayIPv4(out []byte) string {
	// resolveAppleHostGatewayIPv4's awk (`$2 == "00000000" { print $3 }`) already
	// isolates the default route's gateway column, so the only shape we see is a
	// single hex field per line.
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		if ip := routeHexIPv4(strings.TrimSpace(line)); ip != "" {
			return ip
		}
	}
	return ""
}

func routeHexIPv4(field string) string {
	const ipv4HexLen = 8 // a 32-bit IPv4 address is 8 hex digits
	if len(field) != ipv4HexLen {
		return ""
	}
	n, err := strconv.ParseUint(field, 16, 32)
	if err != nil || n == 0 {
		return ""
	}
	// /proc/net/route stores the gateway little-endian, so shift each octet out.
	return net.IPv4(byte(n), byte(n>>8), byte(n>>16), byte(n>>24)).String() //nolint:mnd // octet shifts
}

// dirSize sums the on-disk size of every regular file under root. Used
// by hardened mode to refuse a scan whose workspace is large enough to
// fill the host disk. Errors during the walk are returned so the caller
// can decide whether to fail the scan or skip the cap.
func dirSize(root string) (int64, error) {
	var total int64
	err := filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}

// hardenedNetworkCreateArgs builds the per-scan internal network. Rootless
// Podman disables DNS so its internal resolver cannot shadow the sidecar's
// egress resolver. Docker has no --disable-dns flag.
func hardenedNetworkCreateArgs(rt ContainerRuntime, name string) []string {
	args := []string{"network", "create", "--internal"}
	if rt.Bin == runtimePodman && rt.Rootless {
		args = append(args, "--disable-dns")
	}
	return append(args, "--", name)
}

// EnsureHardenedNetwork creates an internal container network with the
// given name if it does not already exist. --internal blocks routes
// to external networks; the container can still reach the host via
// the bridge gateway, which is how it reaches the host egress proxy, and on
// Docker Engine it also reaches every host service bound to all interfaces,
// which is why HardeningSupportError refuses --hardened there. The function
// is idempotent: a retry of a scan that crashed after the network was created
// (but before the post-scan rm ran) will reuse the existing network instead
// of failing.
func EnsureHardenedNetwork(rt ContainerRuntime, name string) error {
	if out, err := exec.Command(runtimeBin(rt), "network", "inspect", "--", name).Output(); err == nil && len(out) > 0 {
		return nil
	}
	cmd := exec.Command(runtimeBin(rt), hardenedNetworkCreateArgs(rt, name)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s network create --internal %s: %w: %s", runtimeBin(rt), name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// hardenedNet bundles a per-scan --internal network name with the host-gateway
// IPv4 resolved against it. setupHardenedNetwork resolves the gateway once and
// threads it through both verifyHardenedNetwork and buildRunArgsForProvider, so a
// hardened scan probes for it a single time instead of once per consumer. The
// zero value (both fields "") is the non-hardened case.
type hardenedNet struct {
	name      string // per-scan --internal network name
	gatewayIP string // host-gateway IPv4 for that network; "" if unresolved
	// proxyEndpoint is the IP:port the scan reaches the egress proxy sidecar at
	// (the sidecar's address on the --internal network, e.g. 10.89.1.2:3128). The
	// scan dials it by IP without depending on internal DNS. "" when there is no
	// sidecar -- the host-proxy path --
	// in which case egress goes through d.ProxyURL via the gateway.
	proxyEndpoint string
	// proxyName is the sidecar's container name, used for status and log lookups
	// (the scan addresses the sidecar by IP via proxyEndpoint, not by name).
	proxyName string
}

// setupHardenedNetwork creates the per-scan --internal network for a hardened
// scan, resolves its host-gateway once, and verifies it where required.
// It returns the network, resolved gateway, and a cleanup function. Errors tear
// down any network or sidecar created before the failure.
func (d ContainerRunner) setupHardenedNetwork(sj SkillJob, image string) (hardenedNet, func(), error) {
	noop := func() {}
	if !d.Hardened {
		return hardenedNet{}, noop, nil
	}
	if sj.ScanID == 0 && sj.IsolationKey == "" {
		return hardenedNet{}, noop, fmt.Errorf("hardened mode requires SkillJob.ScanID or SkillJob.IsolationKey; refusing to share %s0 across jobs", hardenedNetworkPrefix)
	}
	network := hardenedNetworkName(sj.isolationKey())
	if err := EnsureHardenedNetwork(d.Runtime, network); err != nil {
		return hardenedNet{}, noop, fmt.Errorf("create hardened network: %w", err)
	}
	cleanup := func() { _ = exec.Command(runtimeBin(d.Runtime), "network", "rm", "--", network).Run() }
	// Resolve the gateway used by the scan. Docker Desktop reaches the host
	// through the sidecar's default bridge leg, so its probe uses that network.
	probeNetwork := hostGatewayProbeNetwork(d.Runtime, network)
	hn := hardenedNet{name: network, gatewayIP: ResolveHostGatewayIPv4(d.Runtime, image, probeNetwork)}

	// Apple has no host-gateway alias to fall back on: the per-scan --internal
	// network has its own gateway and the proxy env must name its IP, so an
	// unresolved gateway means the scan cannot reach the egress proxy. Fail
	// closed rather than run a container with no working egress path.
	if d.Runtime.Bin == runtimeApple && hn.gatewayIP == "" {
		cleanup()
		return hardenedNet{}, noop, fmt.Errorf("hardened mode: could not resolve the Apple --internal network gateway for %q; cannot route to the egress proxy", network)
	}

	// Start the sidecar before verification. It must be torn down before the
	// network because an attached container prevents network deletion.
	if d.usesEgressSidecar() {
		endpoint, sidecarCleanup, err := d.startProxySidecar(sj, network)
		if err != nil {
			cleanup()
			return hardenedNet{}, noop, fmt.Errorf("start egress proxy sidecar: %w", err)
		}
		netCleanup := cleanup
		cleanup = func() {
			sidecarCleanup()
			netCleanup()
		}
		hn.proxyEndpoint = endpoint
		hn.proxyName = proxySidecarName(sj.isolationKey())
	}

	// Rootful podman's bridge in the host network namespace is trusted, and
	// Docker Engine never gets here because it refuses --hardened. Docker
	// Desktop, rootless podman, and Apple need per-scan proof; see
	// NeedsHardenedNetVerify.
	if d.Runtime.NeedsHardenedNetVerify() {
		if err := d.verifyHardenedNetwork(hn, image); err != nil {
			cleanup()
			return hardenedNet{}, noop, fmt.Errorf("hardened network verification: %w", err)
		}
	}
	return hn, cleanup, nil
}

// startProxySidecar launches the egress proxy as a detached container on the
// per-scan --internal network, then connects the default (egress) network as a
// second leg. Internal-first ordering is load-bearing: it makes the internal
// leg the sidecar's first interface, which is the one its listener binds to
// (see SidecarListenFirstIface), keeping the proxy port unreachable from the
// shared default bridge. The sidecar cannot reach the host skill API until the
// egress leg attaches; its readiness probe polls through that window. It
// returns the host:port the scan points HTTPS_PROXY at and a cleanup that
// force-removes the container. The sidecar self-gates its listener on reaching
// the host skill API (see runProxy / WaitHostAPIReachable), so a successful
// proxy-reach probe in verifyHardenedNetwork transitively proves the whole
// scan -> sidecar -> host-API chain.
func (d ContainerRunner) startProxySidecar(sj SkillJob, network string) (endpoint string, cleanup func(), err error) {
	noop := func() {}
	if d.Egress.GatewayIP == "" {
		// Without the host-gateway IPv4 the sidecar cannot reach the host skill
		// API; refuse rather than start a sidecar that would 502 every API call.
		return "", noop, fmt.Errorf("no host-gateway IPv4 resolved for the %s egress sidecar", runtimeBin(d.Runtime))
	}
	name := proxySidecarName(sj.isolationKey())
	rmName := func() { _ = exec.Command(runtimeBin(d.Runtime), "rm", "-f", "--", name).Run() }
	// A residual sidecar from a crashed scan with this id would clash on the name
	// and pin the network; remove it first (no-op when absent).
	rmName()

	if out, e := exec.Command(runtimeBin(d.Runtime), d.proxySidecarRunArgs(name, network)...).CombinedOutput(); e != nil {
		rmName() // a failed `run -d` can still leave a created container behind
		return "", noop, fmt.Errorf("%s run sidecar: %w: %s", runtimeBin(d.Runtime), e, strings.TrimSpace(string(out)))
	}

	// The egress leg uses the runtime's named default bridge. Rootless podman's
	// default pasta network cannot be connected to an existing container.
	egressNetwork := sidecarEgressNetwork(d.Runtime)
	if out, e := exec.Command(runtimeBin(d.Runtime), "network", "connect", "--", egressNetwork, name).CombinedOutput(); e != nil {
		rmName()
		return "", noop, fmt.Errorf("%s network connect %s: %w: %s", runtimeBin(d.Runtime), egressNetwork, e, strings.TrimSpace(string(out)))
	}
	// Reach the sidecar by address so this path does not depend on internal DNS.
	ip, e := d.sidecarNetworkIP(name, network)
	if e != nil {
		rmName()
		return "", noop, fmt.Errorf("resolve egress sidecar address on %s: %w", network, e)
	}
	return net.JoinHostPort(ip, proxySidecarPort), rmName, nil
}

// sidecarNetworkIP returns the sidecar's IP on the per-scan --internal network.
// The scan uses the address directly so it does not depend on that network's DNS.
func (d ContainerRunner) sidecarNetworkIP(name, network string) (string, error) {
	format := fmt.Sprintf(`{{(index .NetworkSettings.Networks %q).IPAddress}}`, network)
	out, err := exec.Command(runtimeBin(d.Runtime), "inspect", "--format", format, "--", name).Output()
	if err != nil {
		return "", fmt.Errorf("%s inspect %s: %w", runtimeBin(d.Runtime), name, err)
	}
	ip := strings.TrimSpace(string(out))
	if ip == "" {
		return "", fmt.Errorf("sidecar %q has no address on network %q", name, network)
	}
	return ip, nil
}

// proxySidecarRunArgs builds the detached `run` args for the egress proxy
// sidecar: locked down (cap-drop ALL, read-only rootfs, no-new-privileges, a
// small noexec /tmp tmpfs), on the per-scan --internal network with the
// host-gateway alias wired to the resolved IPv4 so it reaches the host skill
// API once its egress leg attaches, running `scrutineer proxy` with its config
// passed via env. The --internal network MUST be the run-time network: that
// makes it the sidecar's first interface, the one the SidecarListenFirstIface
// listen keyword binds to; startProxySidecar connects the default (egress)
// bridge afterwards, so the listener never faces it. It deliberately runs the
// DEFAULT runner image (d.image()), which is guaranteed to carry the scrutineer
// binary, not the per-scan profile image. The required-capability flag makes a
// stale binary fail closed instead of serving without the host-API CONNECT
// guard. No --rm, so a sidecar that exits on an unreachable host API lingers
// long enough for verifyHardenedNetwork to capture its logs.
func (d ContainerRunner) proxySidecarRunArgs(name, network string) []string {
	args := runtimeRunArgs(d.Runtime,
		"-d",
		"--name", name,
		"--network", network,
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
		"--add-host", HostGatewayAlias+":"+d.Egress.GatewayIP,
	)
	for _, e := range EgressSidecarEnv(d.Egress, SidecarListenFirstIface+":"+proxySidecarPort) {
		args = append(args, "-e", e)
	}
	capability := ProxyCapabilityDenyAPIConnect
	if len(d.Egress.Grants) > 0 {
		capability += "," + ProxyCapabilityEgressPortGrants
	}
	return append(args, "--", d.image(), "scrutineer", "proxy", "--require-capability="+capability)
}

// EgressSidecarEnv returns the SCRUTINEER_PROXY_* environment assignments the
// container runner injects into the egress proxy sidecar. It is the single
// source of truth for the host<->sidecar env contract: the runner sets these
// (proxySidecarRunArgs) and `scrutineer proxy` reads them back, so both sides
// must agree on the names. listen is the full listen address; its host may be
// the SidecarListenFirstIface keyword, which the sidecar resolves to its own
// --internal address at startup (the host cannot know it before the container
// exists).
func EgressSidecarEnv(cfg EgressSidecarConfig, listen string) []string {
	env := []string{
		"SCRUTINEER_PROXY_TOKEN=" + cfg.Token,
		"SCRUTINEER_PROXY_ALLOW=" + strings.Join(cfg.Allow, ","),
		"SCRUTINEER_PROXY_API_HOST=" + cfg.GatewayIP,
		"SCRUTINEER_PROXY_API_PORT=" + cfg.APIPort,
		"SCRUTINEER_PROXY_HOST_PORTS=" + strings.Join(cfg.HostPorts, ","),
		"SCRUTINEER_PROXY_LISTEN=" + listen,
	}
	if len(cfg.Grants) > 0 {
		env = append(env, "SCRUTINEER_PROXY_GRANTS="+egressgrant.Format(cfg.Grants))
	}
	return env
}

// teardownHardenedScan runs at the end of a hardened scan: it forwards the
// egress proxy sidecar's noteworthy logs (allowlist denials, failures) into the
// scan record before tearing everything down, so those egress decisions survive
// the ephemeral sidecar instead of vanishing with it. cleanupNetwork removes the
// sidecar and then its network. Deferred by RunSkill; a no-sidecar scan just
// runs cleanupNetwork.
func (d ContainerRunner) teardownHardenedScan(sj SkillJob, hnet hardenedNet, cleanupNetwork func(), emit func(Event)) {
	if hnet.proxyEndpoint != "" {
		d.emitSidecarLogs(proxySidecarName(sj.isolationKey()), emit)
	}
	cleanupNetwork()
}

// emitSidecarLogs captures the egress proxy sidecar's logs (while it still
// exists) and forwards the noteworthy lines into the scan's event stream.
// Best-effort: an already-gone sidecar or a logs failure yields nothing.
func (d ContainerRunner) emitSidecarLogs(name string, emit func(Event)) {
	out, err := exec.Command(runtimeBin(d.Runtime), "logs", "--", name).CombinedOutput()
	if err != nil {
		return
	}
	emitProxyLogLines(out, emit)
}

// emitProxyLogLines forwards the WARN/ERROR lines of a sidecar's log output into
// the scan record (prefixed "egress-proxy:"), dropping routine INFO readiness
// chatter so a clean scan stays quiet. The sidecar logs allowlist denials and
// failures at WARN/ERROR, so this is what preserves a hardened scan's egress
// decisions for the operator.
func emitProxyLogLines(out []byte, emit func(Event)) {
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" && noteworthyProxyLogLine(line) {
			emit(Event{Kind: KindEgress, Text: "egress-proxy: " + line})
		}
	}
}

// noteworthyProxyLogLine reports whether a sidecar log line is worth surfacing
// into the scan record -- denials and failures (WARN/ERROR), not routine INFO.
func noteworthyProxyLogLine(line string) bool {
	return strings.Contains(line, "level=WARN") || strings.Contains(line, "level=ERROR")
}

// VerifyProxyBinary smoke-tests that the runner image's `scrutineer proxy`
// supports the host-required API CONNECT policy. A missing or stale binary
// would otherwise fail later with a cryptic per-scan exec error; this turns
// that into one clear startup failure. It is a no-op when the image is not
// present locally yet (the first scan pulls it and the actual sidecar command
// enforces the same capability), matching container.VerifyKeepID.
// Only meaningful on the sidecar path; the caller checks the runtime trait.
// The extra capabilities, such as ProxyCapabilityEgressPortGrants when the
// operator configured egress policies, are required on top of the base one.
func VerifyProxyBinary(ctx context.Context, rt ContainerRuntime, image string, extra ...string) error {
	if image == "" || !imageExistsLocally(ctx, rt, image) {
		return nil
	}
	args := proxyBinaryCheckArgs(rt, image, extra...)
	out, err := exec.CommandContext(ctx, runtimeBin(rt), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("runner image %q does not support the hardened egress proxy policy "+
			"required by this scrutineer binary (update it or rebuild it from Dockerfile.runner): %w: %s",
			image, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func proxyBinaryCheckArgs(rt ContainerRuntime, image string, extra ...string) []string {
	caps := append([]string{ProxyCapabilityDenyAPIConnect}, extra...)
	return runtimeRunArgs(rt, "--rm", "--pull", "never",
		"--", image, "scrutineer", "proxy",
		"--require-capability="+strings.Join(caps, ","), "-h")
}

// verifyHardenedNetwork fails closed when the per-scan --internal network does
// not deliver the isolation --hardened promises. It is used on podman, where
// rootless network backends (pasta, slirp4netns, netavark) implement --internal
// differently enough from docker's bridge driver that the property must be
// proven, not assumed. Two short-lived probes run on the network:
//
//	(a) a container with no proxy env must FAIL to reach a routable public IP
//	    (a literal address, so a pass means no IP-level egress rather than
//	    merely blocked DNS); and
//	(b) a container must still reach the egress proxy -- the sidecar by its IP on
//	    this network, or the host proxy through the gateway when there is no
//	    sidecar.
//
// Any probe that cannot even run (image won't start, curl missing) is treated
// as a failure: the runner must never fall back to a weaker sandbox silently.
func (d ContainerRunner) verifyHardenedNetwork(hn hardenedNet, image string) error {
	network := hn.name

	out, err := exec.Command(runtimeBin(d.Runtime), hardenedEgressBlockArgs(d.Runtime, network, image)...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Errorf("egress-block probe could not run on network %q: %w: %s", network, err, s)
	}
	if strings.Contains(s, "NOCURL") {
		return fmt.Errorf("runner image %q lacks curl, which hardened verification needs", image)
	}
	if !strings.Contains(s, "BLOCKED") {
		return fmt.Errorf("internal network %q did not block external egress (probe output: %q); refusing to run a weaker sandbox than --hardened promises", network, s)
	}

	if hn.proxyEndpoint != "" {
		return d.verifyProxySidecarReachable(hn, image)
	}
	return d.verifyHostProxyReachable(hn, image)
}

// verifyHostProxyReachable runs probe (b) for the host-proxy path: a throwaway
// container on the --internal network, wiring the gateway alias exactly as the
// real run does, must reach the host egress proxy. Docker Engine, rootful podman,
// and Apple use this path; other hardened runtimes use the sidecar path.
func (d ContainerRunner) verifyHostProxyReachable(hn hardenedNet, image string) error {
	gwTarget := "host-gateway"
	if hn.gatewayIP != "" {
		gwTarget = hn.gatewayIP
	}
	port, err := proxyPortFromURL(d.ProxyURL)
	if err != nil {
		return fmt.Errorf("parse proxy url: %w", err)
	}
	out, err := exec.Command(runtimeBin(d.Runtime), hardenedProxyReachArgs(d.Runtime, hn.name, gwTarget, port, image)...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Errorf("proxy-reach probe could not run on network %q: %w: %s", hn.name, err, s)
	}
	if !strings.Contains(s, "REACHED") {
		return fmt.Errorf("internal network %q cannot reach the host egress proxy at %s:%s (probe output: %q); the only egress path is broken", hn.name, gwTarget, port, s)
	}
	return nil
}

// verifyProxySidecarReachable runs probe (b) for the sidecar path: a throwaway
// container on the --internal network must reach the egress proxy sidecar at its
// --internal IP. The sidecar holds its listener until it has confirmed it can
// reach the host skill API, so reachability here transitively proves the whole
// scan -> sidecar -> host-API chain. It retries because the sidecar may still be
// running that upstream check when verification starts; if the sidecar exits
// first (e.g. the backend never forwards host-gateway to the host loopback), or
// the deadline passes, the error is enriched with the sidecar's logs, which name
// the real cause.
func (d ContainerRunner) verifyProxySidecarReachable(hn hardenedNet, image string) error {
	name := hn.proxyName
	deadline := time.Now().Add(proxySidecarReadyTimeout)
	var last string
	for {
		out, err := exec.Command(runtimeBin(d.Runtime), sidecarReachArgs(d.Runtime, hn.name, hn.proxyEndpoint, image)...).CombinedOutput()
		last = strings.TrimSpace(string(out))
		if err == nil && strings.Contains(last, "REACHED") {
			return nil
		}
		// If the sidecar has exited, stop early and surface its logs rather than
		// waiting out the whole deadline -- its stderr names the real cause.
		if !d.sidecarRunning(name) {
			return fmt.Errorf("egress proxy sidecar %q exited before becoming reachable on network %q; sidecar logs: %s", name, hn.name, d.sidecarLogTail(name))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("internal network %q cannot reach the egress proxy sidecar at %s (probe output: %q); sidecar logs: %s", hn.name, hn.proxyEndpoint, last, d.sidecarLogTail(name))
		}
		time.Sleep(proxySidecarReadyPoll)
	}
}

// sidecarRunning reports whether the named sidecar container is still running.
// A non-running sidecar during verification means it gave up reaching the host
// skill API and exited, so verification should fail fast with its logs.
func (d ContainerRunner) sidecarRunning(name string) bool {
	out, err := exec.Command(runtimeBin(d.Runtime), "inspect", "--format", "{{.State.Running}}", "--", name).Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// sidecarLogTail returns the tail of the sidecar's logs for error enrichment.
func (d ContainerRunner) sidecarLogTail(name string) string {
	out, _ := exec.Command(runtimeBin(d.Runtime), "logs", "--tail", "20", "--", name).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "(no logs)"
	}
	return s
}

// hardenedEgressBlockArgs builds the `run` args for probe (a): a container on
// the per-scan --internal network, no proxy env, that must fail to reach a
// routable public IP. A literal IP avoids a false pass from blocked DNS. curl
// absence is reported as NOCURL so the caller can fail closed rather than read
// the curl-not-found exit as "egress blocked". runtimeRunArgs keeps Apple's
// --progress none out of the probe output.
func hardenedEgressBlockArgs(rt ContainerRuntime, network, image string) []string {
	const script = `command -v curl >/dev/null 2>&1 || { echo NOCURL; exit 0; }
curl -s -m 5 -o /dev/null http://1.1.1.1 && echo REACHED || echo BLOCKED`
	return runtimeRunArgs(rt, "--rm", "--cap-drop", "ALL", "--network", network,
		"--entrypoint", "sh", "--", image, "-c", script)
}

// hardenedProxyReachArgs builds the `run` args for probe (b): a container on the
// per-scan --internal network that must reach the host egress proxy. curl exit 0
// (the proxy answers, e.g. 407 without auth) means the TCP path to the host is
// open. docker/podman wire the host-gateway alias with --add-host exactly as the
// real run does; Apple's CLI has no --add-host, so the probe targets the
// resolved gateway IP directly -- the same address buildRunArgsForProvider points the proxy
// env at for an Apple hardened scan.
func hardenedProxyReachArgs(rt ContainerRuntime, network, gatewayIP, proxyPort, image string) []string {
	args := runtimeRunArgs(rt, "--rm", "--cap-drop", "ALL", "--network", network)
	var target string
	if supportsHostGatewayAddHost(rt) {
		args = append(args, "--add-host", HostGatewayAlias+":"+gatewayIP)
		target = "http://" + HostGatewayAlias + ":" + proxyPort + "/"
	} else {
		target = "http://" + net.JoinHostPort(gatewayIP, proxyPort) + "/"
	}
	script := "curl -s -m 5 -o /dev/null " + target + " && echo REACHED || echo UNREACHABLE"
	return append(args, "--entrypoint", "sh", "--", image, "-c", script)
}

// sidecarReachArgs builds the `run` args for the sidecar variant of probe (b): a
// throwaway container on the per-scan --internal network that must reach the
// egress proxy sidecar at endpoint (its IP:port on that network, so no name
// resolution or --add-host is needed). curl exit 0 (the proxy
// answers, e.g. 407 without auth) means the in-network path to the sidecar is
// open, which by the sidecar's readiness gate also means the host API is
// reachable through it.
func sidecarReachArgs(rt ContainerRuntime, network, endpoint, image string) []string {
	target := "http://" + endpoint + "/"
	script := "curl -s -m 5 -o /dev/null " + target + " && echo REACHED || echo UNREACHABLE"
	return runtimeRunArgs(rt,
		"--rm", "--cap-drop", "ALL", "--network", network,
		"--entrypoint", "sh", "--", image, "-c", script,
	)
}

// proxyPortFromURL extracts the port from a proxy URL of the shape ProxyURL
// produces (http://user:tok@HOST:PORT).
func proxyPortFromURL(proxyURL string) (string, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return "", err
	}
	if u.Port() == "" {
		return "", fmt.Errorf("no port in proxy url %q", proxyURL)
	}
	return u.Port(), nil
}

// SweepOrphanHardenedNetworks removes per-scan hardened networks
// left over by previous scrutineer processes (typically after a crash
// mid-scan). The runtime refuses to remove a network that still has
// containers attached, so a concurrently running scan from another
// scrutineer instance is safe from this sweep. Returns the number of
// networks actually removed; rm failures are intentionally swallowed
// since a busy network is exactly what we want to leave alone.
func SweepOrphanHardenedNetworks(rt ContainerRuntime) (int, error) {
	out, err := exec.Command(runtimeBin(rt), networkListNamesArgs(rt)...).Output()
	if err != nil {
		return 0, fmt.Errorf("%s network list: %w", runtimeBin(rt), err)
	}
	removed := 0
	for _, n := range parseHardenedNetworkNames(out) {
		if err := exec.Command(runtimeBin(rt), "network", "rm", "--", n).Run(); err == nil {
			removed++
		}
	}
	return removed, nil
}

// networkListNamesArgs returns the args that list one network name per line.
// docker/podman support `network ls --filter name= --format {{.Name}}`; Apple's
// CLI has neither flag, so it lists every name with `network list --quiet`.
// parseHardenedNetworkNames re-applies the prefix filter for all runtimes (the
// docker/podman --filter name= is only a substring match), so listing every
// Apple network and filtering in Go is equivalent.
func networkListNamesArgs(rt ContainerRuntime) []string {
	if rt.Bin == runtimeApple {
		return []string{"network", "list", "--quiet"}
	}
	return []string{"network", "ls", "--filter", "name=" + hardenedNetworkPrefix, "--format", "{{.Name}}"}
}

// parseHardenedNetworkNames extracts strict-prefix matches from the
// output of the runtime's network listing. The docker/podman --filter
// name= is a substring match (and Apple's --quiet is unfiltered), so we
// re-check the prefix here to avoid touching a user-named network that
// happens to contain the substring.
func parseHardenedNetworkNames(out []byte) []string {
	var names []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		name := strings.TrimSpace(line)
		if name != "" && strings.HasPrefix(name, hardenedNetworkPrefix) {
			names = append(names, name)
		}
	}
	return names
}

// SweepOrphanProxySidecars force-removes egress proxy sidecar containers left
// behind by a previous scrutineer process (name prefix proxySidecarPrefix),
// typically after a crash mid-scan. A detached sidecar outlives its parent and
// pins its per-scan --internal network, so SweepOrphanHardenedNetworks cannot
// reclaim that network until the sidecar is gone -- callers run this sweep
// first. It is meant to run at startup, before this process has launched any
// scan, so every match is residue rather than a live sidecar of ours (the same
// single-host operating assumption the scan-id-based network naming already
// makes). Returns the number removed; rm failures are swallowed (a container
// already exiting is fine to skip).
func SweepOrphanProxySidecars(rt ContainerRuntime) (int, error) {
	out, err := exec.Command(runtimeBin(rt), "ps", "-a",
		"--filter", "name="+proxySidecarPrefix,
		"--format", "{{.Names}}").Output()
	if err != nil {
		return 0, fmt.Errorf("%s ps: %w", runtimeBin(rt), err)
	}
	removed := 0
	for _, n := range parseProxySidecarNames(out) {
		if err := exec.Command(runtimeBin(rt), "rm", "-f", "--", n).Run(); err == nil {
			removed++
		}
	}
	return removed, nil
}

// parseProxySidecarNames extracts strict-prefix matches from the runtime's `ps
// --format {{.Names}}`. Its --filter name= is a substring match, so we re-check
// the prefix here to avoid touching a user-named container that merely contains
// the substring.
func parseProxySidecarNames(out []byte) []string {
	var names []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		name := strings.TrimSpace(line)
		if name != "" && strings.HasPrefix(name, proxySidecarPrefix) {
			names = append(names, name)
		}
	}
	return names
}
