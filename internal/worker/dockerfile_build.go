package worker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alpha-omega-security/harness/container"
	"github.com/alpha-omega-security/harness/egress"
)

// BuildKitImage is the rootless BuildKit image that builds OSS Scanner
// Dockerfiles. It is pinned by digest like the base images in
// Dockerfile.runner.
// dockerfilePruneTimeout bounds a whole image prune, including the removals
// it makes while holding agentMu. A var so tests can shorten it.
var dockerfilePruneTimeout = time.Minute

const BuildKitImage = "moby/buildkit:v0.35.2-rootless@sha256:0d706fe3ed5604c894881c3c2b15a15f786f90520c3e40d3954b93c03db52585"

const (
	// dockerfileBuildPrefix names every network and container a build
	// creates, so SweepOrphanDockerfileBuilds can find crash residue.
	dockerfileBuildPrefix      = "scrutineer-build-"
	dockerfileBuildProxyPrefix = dockerfileBuildPrefix + "proxy-"
	dockerfileBuildKitPrefix   = dockerfileBuildPrefix + "kit-"
	// dockerfileBuildImageRepo is the local repository built images are
	// tagged under. The tag is the cache key.
	dockerfileBuildImageRepo = "scrutineer-oss-build"
	// dockerfileBuildRepoLabel carries the repository id on a built image so
	// a newer build can prune the older images of the same repository.
	dockerfileBuildRepoLabel = "org.alpha-omega-security.scrutineer.oss-build.repository"

	dockerfileBuildCPUs   = "4"
	dockerfileBuildMemory = "12g"
	// dockerfileBuildDisk caps BuildKit's state directory, a tmpfs, so it
	// counts towards dockerfileBuildMemory as well.
	dockerfileBuildDisk    = "8g"
	dockerfileBuildPIDs    = "4096"
	dockerfileBuildTimeout = 45 * time.Minute
	// dockerfileBuildCleanupTimeout bounds each teardown command, so a hung
	// Docker CLI cannot hold the scan past its deadline.
	dockerfileBuildCleanupTimeout = 30 * time.Second
	// dockerfileBuildMaxLifetime is longer than any live build's network and
	// containers can exist: the build is capped and its teardown is bounded.
	// Older resources are residue whoever owned them.
	dockerfileBuildMaxLifetime = dockerfileBuildTimeout + 15*time.Minute
	// dockerfileBuildRecheck is how often StartExpiredSweep looks for build
	// resources that have outlived dockerfileBuildMaxLifetime.
	dockerfileBuildRecheck = 30 * time.Minute
	// dockerfileBuildOwnerNSLabel records the PID namespace of the process that
	// created a build resource. Its PID only means something in that namespace.
	dockerfileBuildOwnerNSLabel = "org.alpha-omega-security.scrutineer.build-owner-pidns"
	// dockerfileBuildLogTail is how much of the BuildKit progress log a
	// failed build reports.
	dockerfileBuildLogTail = 4 << 10
	// dockerfileBuildMinDocker is the first Docker Engine whose bridge
	// networks accept the isolated gateway mode.
	dockerfileBuildMinDocker = 28

	buildKitStateDir = "/home/user/.local/share/buildkit"
	buildKitUID      = "1000"
)

// DockerfileBuilder builds an OSS Scanner maintainer Dockerfile into a local
// image. The build runs in a throwaway rootless BuildKit container on its own
// --internal network whose gateway is isolated from the host. Its only way out
// is a harness-proxy sidecar in public mode, which connects to any public
// address and refuses the host's own addresses, private ranges, loopback and
// link-local. Base image pulls and RUN steps both go through that proxy.
type DockerfileBuilder struct {
	Runtime ContainerRuntime
	// RunnerImage supplies the harness-proxy binary for the sidecar. Its image
	// id is part of the cache key, so a new runner rebuilds the image.
	RunnerImage    string
	SELinuxRelabel bool

	// hostAddrs lists this host's interface addresses for the proxy's deny
	// list. Nil uses net.InterfaceAddrs; tests replace it.
	hostAddrs func() ([]net.Addr, error)
	repoLocks sync.Map

	// runCmd runs one runtime command for the agent layer steps and
	// image lookups. Nil runs the runtime binary. Tests replace it.
	runCmd func(ctx context.Context, stdin string, args ...string) (stdout, stderr []byte, err error)
	// probed remembers the agent images whose startup probe passed, by image
	// id, so scans after the first skip the probe container.
	probed sync.Map

	// agentMu guards agentHeld, the agent image tags that a scan has selected
	// and not yet finished with, by count. Pruning leaves them alone.
	agentMu   sync.Mutex
	agentHeld map[string]int
}

// DockerfileBuildRequest is one build: the staged Dockerfile, built against
// the scanned checkout.
type DockerfileBuildRequest struct {
	RepositoryID uint
	Commit       string
	// ContextDir is the checkout after agent directives were stripped.
	ContextDir string
	// DockerfileDir holds the staged copy of the Dockerfile, named Dockerfile.
	DockerfileDir string
	Dockerfile    []byte
	// Scope names what was pruned from the checkout before the build, such as
	// the skip config and a hard sub_path. It is part of the cache key.
	Scope string
	// Rebuild skips the cache. A local repository's working tree can change
	// without its commit changing.
	Rebuild bool
}

// SupportError reports why this runtime cannot build Dockerfiles, or nil.
// Docker Engine 28 is the first release that can isolate a bridge's gateway
// from the host.
func (b *DockerfileBuilder) SupportError() error {
	if runtimeBin(b.Runtime) != "docker" {
		return fmt.Errorf("building the Dockerfile needs Docker, not %s", runtimeBin(b.Runtime))
	}
	major, ok := engineMajor(b.Runtime.Version)
	if !ok || major < dockerfileBuildMinDocker {
		return fmt.Errorf("building the Dockerfile needs Docker Engine %d or newer, detected %q",
			dockerfileBuildMinDocker, b.Runtime.Version)
	}
	return nil
}

func engineMajor(version string) (int, bool) {
	major, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(version), "v"), ".")
	n, err := strconv.Atoi(major)
	return n, err == nil
}

// Build returns the tag of an image built from req, reusing a cached image
// with the same key. The caller falls back to reading the Dockerfile as
// guidance when it returns an error.
func (b *DockerfileBuilder) Build(ctx context.Context, req DockerfileBuildRequest, emit func(Event)) (string, error) {
	if err := b.SupportError(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, dockerfileBuildTimeout)
	defer cancel()
	req, err := absBuildDirs(req)
	if err != nil {
		return "", err
	}
	runnerID, err := b.imageID(ctx, b.RunnerImage)
	if err != nil {
		return "", fmt.Errorf("runner image %s: %w", b.RunnerImage, err)
	}
	key := dockerfileBuildKey(req.Dockerfile, req.Commit, req.Scope, runnerID, BuildKitImage)
	tag := dockerfileBuildImageRepo + ":" + key
	// One build per repository at a time, so a build never prunes the image
	// another has just published.
	unlock, err := b.lockRepository(ctx, req.RepositoryID)
	if err != nil {
		return "", fmt.Errorf("wait for this repository's other build: %w", err)
	}
	defer unlock()
	if !req.Rebuild {
		if _, err := b.imageID(ctx, tag); err == nil {
			emit(Event{Kind: KindText, Text: "oss-scanner: reusing image " + tag + " built from this Dockerfile and checkout"})
			return tag, nil
		}
	}

	suffix, err := randomSuffix()
	if err != nil {
		return "", err
	}
	emit(Event{Kind: KindText, Text: "oss-scanner: building the Dockerfile into " + tag})
	started := time.Now()
	if err := b.buildIsolated(ctx, req, tag, suffix); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("build ran out of time after %s: %w", time.Since(started).Round(time.Second), err)
		}
		return "", err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("oss-scanner: built %s in %s", tag, time.Since(started).Round(time.Second))})
	b.pruneOlderImages(dockerfileBuildRepoLabel, req.RepositoryID, tag)
	return tag, nil
}

// absBuildDirs resolves both mount sources. Docker reads a relative -v source,
// such as one under the default ./data, as a volume name.
func absBuildDirs(req DockerfileBuildRequest) (DockerfileBuildRequest, error) {
	var err error
	if req.ContextDir, err = filepath.Abs(req.ContextDir); err != nil {
		return req, fmt.Errorf("resolve build context: %w", err)
	}
	if req.DockerfileDir, err = filepath.Abs(req.DockerfileDir); err != nil {
		return req, fmt.Errorf("resolve Dockerfile directory: %w", err)
	}
	return req, nil
}

// lockRepository waits for the repository's build slot. A cancelled scan stops
// waiting instead of blocking until the other build ends.
func (b *DockerfileBuilder) lockRepository(ctx context.Context, repositoryID uint) (func(), error) {
	slot, _ := b.repoLocks.LoadOrStore(repositoryID, make(chan struct{}, 1))
	sem := slot.(chan struct{})
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// dockerfileBuildKey hashes everything that changes the built image: the
// Dockerfile, the commit and scope of the checkout it builds, the runner image
// the agent layer will come from and the BuildKit release.
func dockerfileBuildKey(dockerfile []byte, commit, scope, runnerID, buildkit string) string {
	h := sha256.New()
	for _, part := range [][]byte{dockerfile, []byte(commit), []byte(scope), []byte(runnerID), []byte(buildkit)} {
		_, _ = fmt.Fprintf(h, "%d:", len(part))
		_, _ = h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func randomSuffix() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate build id: %w", err)
	}
	return strconv.Itoa(os.Getpid()) + "-" + hex.EncodeToString(b[:]), nil
}

func (b *DockerfileBuilder) bin() string { return runtimeBin(b.Runtime) }

func (b *DockerfileBuilder) imageID(ctx context.Context, image string) (string, error) {
	out, _, err := b.runtime(ctx, "", "image", "inspect", "--format", "{{.Id}}", "--", image)
	if err != nil {
		return "", fmt.Errorf("image inspect: %w", err)
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", errors.New("image inspect returned no id")
	}
	return id, nil
}

// The names carry this process's id, so the startup sweep of another
// instance can tell a live build from residue.
func (b *DockerfileBuilder) buildIsolated(ctx context.Context, req DockerfileBuildRequest, tag, suffix string) error {
	network := dockerfileBuildPrefix + suffix
	proxyName := dockerfileBuildProxyPrefix + suffix
	kitName := dockerfileBuildKitPrefix + suffix
	defer func() {
		_, _ = boundedOutput(b.bin(), "rm", "-f", "--", kitName, proxyName)
		_, _ = boundedOutput(b.bin(), "network", "rm", "--", network)
	}()
	if out, err := exec.CommandContext(ctx, b.bin(), buildNetworkCreateArgs(network)...).CombinedOutput(); err != nil {
		return fmt.Errorf("create build network: %w: %s", err, strings.TrimSpace(string(out)))
	}
	token := NewProxyToken()
	endpoint, err := b.startBuildProxy(ctx, proxyName, network, token)
	if err != nil {
		return err
	}
	return b.runBuildKit(ctx, req, kitName, network, egress.EndpointURL(token, endpoint), tag)
}

// buildNetworkCreateArgs creates the per-build network: internal, so nothing
// on it routes out, with both gateway modes isolated and IPv6 off, so the
// bridge has no address on the host and a RUN step cannot reach host services.
func buildNetworkCreateArgs(network string) []string {
	return []string{"network", "create", "--internal", "--ipv6=false",
		"--label", ownerNSLabel(),
		"--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
		"--opt", "com.docker.network.bridge.gateway_mode_ipv6=isolated",
		"--", network}
}

func (b *DockerfileBuilder) startBuildProxy(ctx context.Context, name, network, token string) (string, error) {
	deny, err := b.hostDenyPrefixes()
	if err != nil {
		return "", err
	}
	cfg := container.SidecarConfig{Token: token, Public: true, Deny: deny}
	cmd := exec.CommandContext(ctx, b.bin(), buildProxyRunArgs(b.RunnerImage, name, network, cfg)...)
	// The token reaches the sidecar through the environment, not argv.
	cmd.Env = append(os.Environ(), container.ProxyTokenEnv+"="+token)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("start build proxy: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// Attached after the run so the internal network stays the sidecar's first
	// interface, the one it listens on.
	egressNetwork := sidecarEgressNetwork(b.Runtime)
	if out, err := exec.CommandContext(ctx, b.bin(), "network", "connect", "--", egressNetwork, name).CombinedOutput(); err != nil {
		return "", fmt.Errorf("connect build proxy to %s: %w: %s", egressNetwork, err, strings.TrimSpace(string(out)))
	}
	format := fmt.Sprintf(`{{(index .NetworkSettings.Networks %q).IPAddress}}`, network)
	out, err := exec.CommandContext(ctx, b.bin(), "inspect", "--format", format, "--", name).Output()
	if err != nil {
		return "", fmt.Errorf("inspect build proxy: %w", err)
	}
	ip := net.ParseIP(strings.TrimSpace(string(out)))
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("build proxy has no IPv4 address on %s", network)
	}
	if err := b.waitProxyListening(ctx, name); err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), proxySidecarPort), nil
}

// buildProxyRunArgs runs harness-proxy from the runner image, locked down like
// the scan sidecar. It has no host API port: a build needs only the internet.
func buildProxyRunArgs(image, name, network string, cfg container.SidecarConfig) []string {
	args := []string{"run", "-d",
		"--name", name,
		"--network", network,
		"--label", ownerNSLabel(),
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
		"-e", container.ProxyTokenEnv,
	}
	for _, env := range container.SidecarEnv(cfg, egress.ListenFirstIface+":"+proxySidecarPort) {
		if !strings.HasPrefix(env, container.ProxyTokenEnv+"=") {
			args = append(args, "-e", env)
		}
	}
	return append(args, "--", image, "harness-proxy", "--require-capability="+egress.CapabilityDenyAPIConnect)
}

// hostDenyPrefixes lists this host's own addresses. Public mode refuses
// private ranges, loopback and link-local already, but a public address bound
// to the host would otherwise be reachable through the sidecar's egress leg.
func (b *DockerfileBuilder) hostDenyPrefixes() ([]netip.Prefix, error) {
	addrsFn := b.hostAddrs
	if addrsFn == nil {
		addrsFn = net.InterfaceAddrs
	}
	addrs, err := addrsFn()
	if err != nil {
		return nil, fmt.Errorf("list host addresses: %w", err)
	}
	var deny []netip.Prefix
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		deny = append(deny, netip.PrefixFrom(ip, ip.BitLen()))
	}
	return deny, nil
}

// waitProxyListening polls the sidecar's log until harness-proxy reports it is
// listening, so BuildKit's first pull does not race its start.
func (b *DockerfileBuilder) waitProxyListening(ctx context.Context, name string) error {
	deadline := time.Now().Add(proxySidecarReadyTimeout)
	for {
		out, _ := exec.CommandContext(ctx, b.bin(), "logs", "--", name).CombinedOutput()
		if strings.Contains(string(out), "egress proxy listening") {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("build proxy did not start: %s", strings.TrimSpace(tailString(string(out), dockerfileBuildLogTail)))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(proxySidecarReadyPoll):
		}
	}
}

// buildKitScript runs the build inside the BuildKit container. The proxy URL
// arrives in the environment and is expanded there, so the token never
// appears in the host's process list. BuildKit leaves the predefined proxy
// build arguments out of the image history.
const buildKitScript = `exec buildctl-daemonless.sh build --frontend dockerfile.v0 ` +
	`--local context=/context --local dockerfile=/dockerfile --opt filename=Dockerfile ` +
	`--opt build-arg:HTTP_PROXY="$HTTP_PROXY" --opt build-arg:HTTPS_PROXY="$HTTPS_PROXY" ` +
	`--opt build-arg:http_proxy="$HTTP_PROXY" --opt build-arg:https_proxy="$HTTPS_PROXY" ` +
	`--opt label:"$BUILD_REPO_LABEL" --output type=docker,name="$BUILD_TAG"`

// buildKitRunArgs grants rootless BuildKit the three unconfined options it
// needs instead of --privileged. It keeps its process sandbox so a RUN step
// cannot signal other processes in the daemon container.
func buildKitRunArgs(name, network string, req DockerfileBuildRequest, relabel bool) []string {
	return []string{"run", "--rm",
		"--name", name,
		"--network", network,
		"--label", ownerNSLabel(),
		"--security-opt", "seccomp=unconfined",
		"--security-opt", "apparmor=unconfined",
		"--security-opt", "systempaths=unconfined",
		"--cpus", dockerfileBuildCPUs,
		"--memory", dockerfileBuildMemory,
		"--memory-swap", dockerfileBuildMemory,
		"--pids-limit", dockerfileBuildPIDs,
		"--tmpfs", buildKitStateDir + ":rw,exec,size=" + dockerfileBuildDisk + ",uid=" + buildKitUID + ",gid=" + buildKitUID,
		"-v", bindMount(req.ContextDir, "/context", relabel, "ro"),
		"-v", bindMount(req.DockerfileDir, "/dockerfile", relabel, "ro"),
		"-e", "HTTP_PROXY", "-e", "HTTPS_PROXY", "-e", "BUILD_TAG", "-e", "BUILD_REPO_LABEL",
		"--entrypoint", "sh",
		"--", BuildKitImage, "-c", buildKitScript,
	}
}

func (b *DockerfileBuilder) runBuildKit(ctx context.Context, req DockerfileBuildRequest, name, network, proxyURL, tag string) error {
	build := exec.CommandContext(ctx, b.bin(), buildKitRunArgs(name, network, req, b.SELinuxRelabel)...)
	build.Env = append(os.Environ(),
		"HTTP_PROXY="+proxyURL, "HTTPS_PROXY="+proxyURL,
		"BUILD_TAG="+tag,
		fmt.Sprintf("BUILD_REPO_LABEL=%s=%d", dockerfileBuildRepoLabel, req.RepositoryID))
	progress := &tailBuffer{limit: dockerfileBuildLogTail}
	build.Stderr = progress
	image, err := build.StdoutPipe()
	if err != nil {
		return err
	}
	load := exec.CommandContext(ctx, b.bin(), "load")
	load.Stdin = image
	loadOut := &tailBuffer{limit: dockerfileBuildLogTail}
	load.Stdout, load.Stderr = loadOut, loadOut
	if err := build.Start(); err != nil {
		return fmt.Errorf("start BuildKit: %w", err)
	}
	if err := load.Start(); err != nil {
		_ = build.Process.Kill()
		_ = build.Wait()
		return fmt.Errorf("start image load: %w", err)
	}
	loadErr := load.Wait()
	if loadErr != nil {
		// Unblock BuildKit if load stopped reading first.
		_, _ = io.Copy(io.Discard, image)
	}
	if err := build.Wait(); err != nil {
		return fmt.Errorf("BuildKit: %w: %s", err, strings.TrimSpace(progress.String()))
	}
	if loadErr != nil {
		return fmt.Errorf("load built image: %w: %s", loadErr, strings.TrimSpace(loadOut.String()))
	}
	return nil
}

// pruneOlderImages keeps only the newest image of a repository, since each
// can be several GB.
// Images are listed by ID with -a, because a rebuild under the same tag
// leaves the previous image untagged and plain image ls hides it. Obsolete tags
// go first: Docker refuses to remove an image by ID while several tags
// reference it.
func (b *DockerfileBuilder) pruneOlderImages(label string, repositoryID uint, keep string) {
	// One deadline for the whole prune, detached from the build's context,
	// which may already be done. It bounds how long agentMu is held below.
	ctx, cancel := context.WithTimeout(context.Background(), dockerfilePruneTimeout)
	defer cancel()
	keepID, err := b.housekeeping(ctx, "image", "inspect", "--format", "{{.Id}}", "--", keep)
	if err != nil || strings.TrimSpace(string(keepID)) == "" {
		return
	}
	out, err := b.housekeeping(ctx, "image", "ls", "-a", "--no-trunc",
		"--filter", fmt.Sprintf("label=%s=%d", label, repositoryID),
		"--format", "{{.ID}}\t{{.Repository}}:{{.Tag}}")
	if err != nil {
		return
	}
	if len(out) >= runtimeOutputCap {
		// The listing was cut, so a held tag or a foreign tag on an image may
		// be missing from it. Pruning from a partial view could remove an image
		// still in use. Skip it this time.
		return
	}
	// Hold agentMu from the held-tag snapshot to the last removal, so a scan
	// cannot take a hold on a tag this loop is about to remove.
	if !b.lockAgentsUntil(ctx) {
		return
	}
	defer b.agentMu.Unlock()
	tags, ids := pruneTargets(out, strings.TrimSpace(string(keepID)), keep, slices.Collect(maps.Keys(b.agentHeld)))
	for _, ref := range append(tags, ids...) {
		if ctx.Err() != nil {
			// Out of time: leave the rest for the next build's prune rather
			// than keep scans waiting on agentMu.
			return
		}
		_, _ = b.housekeeping(ctx, "image", "rm", "--", ref)
	}
}

// lockAgentsUntil takes agentMu, giving up when ctx ends first so a prune
// waiting behind another one stays within its own deadline.
func (b *DockerfileBuilder) lockAgentsUntil(ctx context.Context) bool {
	for !b.agentMu.TryLock() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(agentLockPoll):
		}
	}
	return true
}

// agentLockPoll is how often a waiting prune retries agentMu.
const agentLockPoll = 10 * time.Millisecond

// housekeeping runs one image command through the runtime seam under ctx.
func (b *DockerfileBuilder) housekeeping(ctx context.Context, args ...string) ([]byte, error) {
	out, _, err := b.runtime(ctx, "", args...)
	return out, err
}

// holdAgentImage marks an agent image tag as in use until the returned
// function is called, so a concurrent build's prune leaves it alone. The
// function is safe to call more than once.
func (b *DockerfileBuilder) holdAgentImage(tag string) func() {
	b.agentMu.Lock()
	if b.agentHeld == nil {
		b.agentHeld = make(map[string]int)
	}
	b.agentHeld[tag]++
	b.agentMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.agentMu.Lock()
			defer b.agentMu.Unlock()
			if b.agentHeld[tag]--; b.agentHeld[tag] <= 0 {
				delete(b.agentHeld, tag)
			}
		})
	}
}

// heldAgentTags lists the agent image tags that are in use.
func (b *DockerfileBuilder) heldAgentTags() []string {
	b.agentMu.Lock()
	defer b.agentMu.Unlock()
	return slices.Collect(maps.Keys(b.agentHeld))
}

// boundedOutput runs a teardown or housekeeping command under its own
// deadline, detached from the build's context, which may already be done.
func boundedOutput(bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dockerfileBuildCleanupTimeout)
	defer cancel()
	return exec.CommandContext(ctx, bin, args...).Output()
}

// pruneTargets splits "ID\trepository:tag" lines of image ls into the tags to
// untag (all but keepTag) and the ids to remove (all but keepID), each once.
// Held tags and their ids are kept. Only keepTag's repository and untagged
// images count: an agent image inherits its base's labels, so it appears in
// the build listing but belongs to its own prune.
func pruneTargets(out []byte, keepID, keepTag string, held []string) (tags, ids []string) {
	repo, _, _ := strings.Cut(keepTag, ":")
	heldIDs := heldImageIDs(out, held)
	// An image that also carries a tag outside this repository belongs to
	// someone else as well. Its obsolete tag here can go but the image stays.
	foreignIDs := foreignTaggedIDs(out, repo)
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		id, tag, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if id == "" || (!strings.HasPrefix(tag, "<none>") && !strings.HasPrefix(tag, repo+":")) {
			continue
		}
		if strings.HasPrefix(tag, repo+":") && tag != keepTag && !slices.Contains(held, tag) && !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
		if id != keepID && !slices.Contains(heldIDs, id) && !slices.Contains(foreignIDs, id) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return tags, ids
}

// foreignTaggedIDs returns the ids that image ls output lists with a tag
// outside repo.
func foreignTaggedIDs(out []byte, repo string) []string {
	var ids []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		id, tag, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if id != "" && !strings.HasPrefix(tag, "<none>") && !strings.HasPrefix(tag, repo+":") && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// heldImageIDs returns the ids that image ls output lists for the held tags.
func heldImageIDs(out []byte, held []string) []string {
	var ids []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		id, tag, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if id != "" && slices.Contains(held, tag) {
			ids = append(ids, id)
		}
	}
	return ids
}

// SweepOrphanDockerfileBuilds removes build containers and networks that no
// live build owns. It runs at startup, before this process starts a build. A
// live build of another instance on the same daemon is left alone, including
// one from another PID namespace.
func SweepOrphanDockerfileBuilds(rt ContainerRuntime) (int, error) {
	return sweepDockerfileBuilds(rt, orphanBuildResources)
}

// StartExpiredSweep removes build resources older than any live build can be,
// every dockerfileBuildRecheck until ctx ends. The startup sweep keeps a young
// build from another PID namespace, so one that crashed is reclaimed here
// once it has aged. Age alone is safe while this process builds, since none
// of its live builds can be that old.
func (b *DockerfileBuilder) StartExpiredSweep(ctx context.Context, log *slog.Logger) {
	ticker := time.NewTicker(dockerfileBuildRecheck)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		removed, err := sweepDockerfileBuilds(b.Runtime, expiredBuildResources)
		switch {
		case err != nil && log != nil:
			log.Warn("expired Dockerfile build sweep failed", "err", err)
		case removed > 0 && log != nil:
			log.Info("removed expired Dockerfile build containers and networks", "count", removed)
		}
	}
}

// sweepDockerfileBuilds removes the build containers, then the networks, that
// pick selects.
func sweepDockerfileBuilds(rt ContainerRuntime, pick func([]buildResource, time.Time) []string) (int, error) {
	bin := runtimeBin(rt)
	format := "{{.Names}}\t{{.Label \"" + dockerfileBuildOwnerNSLabel + "\"}}\t{{.CreatedAt}}"
	removed := 0
	containers, err := boundedOutput(bin, "ps", "-a", "--filter", "name="+dockerfileBuildPrefix, "--format", format)
	if err != nil {
		return 0, fmt.Errorf("%s ps: %w", bin, err)
	}
	for _, name := range pick(parseBuildResources(containers), time.Now()) {
		if _, err := boundedOutput(bin, "rm", "-f", "--", name); err == nil {
			removed++
		}
	}
	networkFormat := strings.Replace(format, "{{.Names}}", "{{.Name}}", 1)
	networks, err := boundedOutput(bin, "network", "ls", "--filter", "name="+dockerfileBuildPrefix, "--format", networkFormat)
	if err != nil {
		return removed, fmt.Errorf("%s network ls: %w", bin, err)
	}
	for _, name := range pick(parseBuildResources(networks), time.Now()) {
		if _, err := boundedOutput(bin, "network", "rm", "--", name); err == nil {
			removed++
		}
	}
	return removed, nil
}

// buildResource is one listed build container or network.
type buildResource struct {
	name    string
	ownerNS string
	created time.Time
}

// parseBuildResources reads "name\townerNS\tcreatedAt" lines, keeping only
// names with the build prefix. The runtime's name filter matches substrings,
// so a user's container that merely contains the prefix is left alone.
func parseBuildResources(out []byte) []buildResource {
	var resources []buildResource
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		name, rest, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if !strings.HasPrefix(name, dockerfileBuildPrefix) {
			continue
		}
		ownerNS, created, _ := strings.Cut(rest, "\t")
		r := buildResource{name: name, ownerNS: ownerNS}
		// The trailing zone name is dropped: time.Parse rejects one like
		// "+0330", which zones without an abbreviation print.
		if i := strings.LastIndexByte(created, ' '); i > 0 {
			created = created[:i]
		}
		r.created, _ = time.Parse("2006-01-02 15:04:05.999999999 -0700", created)
		resources = append(resources, r)
	}
	return resources
}

// orphanBuildResources returns the names no live build owns. In this process's
// PID namespace the owner PID decides: a name carrying this process's own PID
// was left by an earlier process, since the sweep runs before any build of its
// own. From another namespace, or when the namespace is unknown, a PID proves
// nothing, so only age does: nothing live outlasts dockerfileBuildMaxLifetime.
// A name without a readable owner or creation time is kept, so only clear
// residue is removed.
func orphanBuildResources(resources []buildResource, now time.Time) []string {
	return orphansFor(resources, now, os.Getpid(), pidNamespace())
}

func orphansFor(resources []buildResource, now time.Time, self int, selfNS string) []string {
	var orphans []string
	for _, r := range resources {
		pid, ok := buildOwnerPID(r.name)
		if !ok {
			continue
		}
		var orphan bool
		if selfNS != "" && r.ownerNS == selfNS {
			orphan = pid == self || !processRunning(pid)
		} else {
			orphan = expired(r, now)
		}
		if orphan {
			orphans = append(orphans, r.name)
		}
	}
	return orphans
}

// expiredBuildResources returns the names older than any live build can be,
// whatever namespace owns them.
func expiredBuildResources(resources []buildResource, now time.Time) []string {
	var names []string
	for _, r := range resources {
		if _, ok := buildOwnerPID(r.name); ok && expired(r, now) {
			names = append(names, r.name)
		}
	}
	return names
}

func expired(r buildResource, now time.Time) bool {
	return !r.created.IsZero() && now.Sub(r.created) > dockerfileBuildMaxLifetime
}

func ownerNSLabel() string { return dockerfileBuildOwnerNSLabel + "=" + pidNamespace() }

// buildOwnerPID reads the owner's process id from a name randomSuffix built.
func buildOwnerPID(name string) (int, bool) {
	rest := name
	for _, prefix := range []string{dockerfileBuildKitPrefix, dockerfileBuildProxyPrefix, dockerfileBuildPrefix} {
		if r, ok := strings.CutPrefix(name, prefix); ok {
			rest = r
			break
		}
	}
	pidText, id, ok := strings.Cut(rest, "-")
	if !ok || len(id) != 12 {
		return 0, false
	}
	if _, err := hex.DecodeString(id); err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(pidText)
	return pid, err == nil && pid > 0
}

// tailBuffer keeps the last limit bytes written to it.
type tailBuffer struct {
	limit int
	buf   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.limit {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-t.limit:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.buf) }

func tailString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[len(s)-limit:]
}
