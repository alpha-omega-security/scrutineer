package worker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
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
	keyLocks  sync.Map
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
}

// SupportError reports why this runtime cannot build Dockerfiles, or nil.
// The first version supports Docker only, from the engine release that
// isolates a bridge's gateway from the host.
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
	runnerID, err := b.imageID(ctx, b.RunnerImage)
	if err != nil {
		return "", fmt.Errorf("runner image %s: %w", b.RunnerImage, err)
	}
	key := dockerfileBuildKey(req.Dockerfile, req.Commit, runnerID, BuildKitImage)
	tag := dockerfileBuildImageRepo + ":" + key
	lock := b.keyLock(key)
	lock.Lock()
	defer lock.Unlock()
	if _, err := b.imageID(ctx, tag); err == nil {
		emit(Event{Kind: KindText, Text: "oss-scanner: reusing image " + tag + " built from this Dockerfile and commit"})
		return tag, nil
	}

	ctx, cancel := context.WithTimeout(ctx, dockerfileBuildTimeout)
	defer cancel()
	suffix, err := randomSuffix()
	if err != nil {
		return "", err
	}
	emit(Event{Kind: KindText, Text: "oss-scanner: building the Dockerfile into " + tag})
	started := time.Now()
	if err := b.buildIsolated(ctx, req, tag, suffix); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", fmt.Errorf("build timed out after %s: %w", dockerfileBuildTimeout, err)
		}
		return "", err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("oss-scanner: built %s in %s", tag, time.Since(started).Round(time.Second))})
	b.pruneOlderImages(req.RepositoryID, tag)
	return tag, nil
}

func (b *DockerfileBuilder) keyLock(key string) *sync.Mutex {
	lock, _ := b.keyLocks.LoadOrStore(key, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// dockerfileBuildKey hashes everything that changes the built image: the
// Dockerfile, the commit it builds, the runner image the agent layer will
// come from and the BuildKit release.
func dockerfileBuildKey(dockerfile []byte, commit, runnerID, buildkit string) string {
	h := sha256.New()
	for _, part := range [][]byte{dockerfile, []byte(commit), []byte(runnerID), []byte(buildkit)} {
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
	out, err := exec.CommandContext(ctx, b.bin(), "image", "inspect", "--format", "{{.Id}}", "--", image).Output()
	if err != nil {
		return "", fmt.Errorf("image inspect: %w", err)
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", errors.New("image inspect returned no id")
	}
	return id, nil
}

// buildIsolated creates the network and sidecar, runs BuildKit and always
// tears all three down again.
func (b *DockerfileBuilder) buildIsolated(ctx context.Context, req DockerfileBuildRequest, tag, suffix string) error {
	network := dockerfileBuildPrefix + suffix
	proxyName := dockerfileBuildProxyPrefix + suffix
	kitName := dockerfileBuildKitPrefix + suffix
	defer func() {
		// Background context: the build's own may already be cancelled.
		_ = exec.Command(b.bin(), "rm", "-f", "--", kitName, proxyName).Run()
		_ = exec.Command(b.bin(), "network", "rm", "--", network).Run()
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

// buildKitRunArgs runs rootless BuildKit with the three unconfined options its
// rootless mode needs (seccomp, AppArmor and system paths) in place of
// --privileged. It keeps the process sandbox, so a RUN step cannot signal
// other processes in the daemon container. The checkout and the staged
// Dockerfile are mounted read-only. The image streams to stdout.
func buildKitRunArgs(name, network string, req DockerfileBuildRequest, relabel bool) []string {
	return []string{"run", "--rm",
		"--name", name,
		"--network", network,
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

// pruneOlderImages removes this repository's other built images. One image
// per repository is kept, the newest.
func (b *DockerfileBuilder) pruneOlderImages(repositoryID uint, keep string) {
	out, err := exec.Command(b.bin(), "image", "ls",
		"--filter", fmt.Sprintf("label=%s=%d", dockerfileBuildRepoLabel, repositoryID),
		"--format", "{{.Repository}}:{{.Tag}}").Output()
	if err != nil {
		return
	}
	for _, image := range olderBuildImages(out, keep) {
		_ = exec.Command(b.bin(), "image", "rm", "--", image).Run()
	}
}

func olderBuildImages(out []byte, keep string) []string {
	var older []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		image := strings.TrimSpace(line)
		if strings.HasPrefix(image, dockerfileBuildImageRepo+":") && image != keep {
			older = append(older, image)
		}
	}
	return older
}

// SweepOrphanDockerfileBuilds removes build containers and networks left by a
// process that exited mid-build. It runs at startup, before any build.
func SweepOrphanDockerfileBuilds(rt ContainerRuntime) (int, error) {
	bin := runtimeBin(rt)
	containers, err := exec.Command(bin, "ps", "-a", "--filter", "name="+dockerfileBuildPrefix, "--format", "{{.Names}}").Output()
	if err != nil {
		return 0, fmt.Errorf("%s ps: %w", bin, err)
	}
	removed := 0
	for _, name := range buildResourceNames(containers) {
		if exec.Command(bin, "rm", "-f", "--", name).Run() == nil {
			removed++
		}
	}
	networks, err := exec.Command(bin, "network", "ls", "--filter", "name="+dockerfileBuildPrefix, "--format", "{{.Name}}").Output()
	if err != nil {
		return removed, fmt.Errorf("%s network ls: %w", bin, err)
	}
	for _, name := range buildResourceNames(networks) {
		if exec.Command(bin, "network", "rm", "--", name).Run() == nil {
			removed++
		}
	}
	return removed, nil
}

// buildResourceNames keeps the lines that start with dockerfileBuildPrefix.
// The runtime's name filter matches substrings, so a user's container that
// merely contains the prefix is left alone.
func buildResourceNames(out []byte) []string {
	var names []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		if name := strings.TrimSpace(line); strings.HasPrefix(name, dockerfileBuildPrefix) {
			names = append(names, name)
		}
	}
	return names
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
