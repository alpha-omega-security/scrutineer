package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	// dockerfileAgentImageRepo is the local repository the maintainer image
	// plus the agent layer is tagged under. The tag is the cache key.
	dockerfileAgentImageRepo = "scrutineer-oss-agent"
	// dockerfileAgentRepoLabel carries the repository id on an agent image so
	// a newer one can prune the older agent images of the same repository.
	dockerfileAgentRepoLabel = "org.alpha-omega-security.scrutineer.oss-agent.repository"

	// agentImageTimeout bounds the layer build and the startup probe together.
	agentImageTimeout = 10 * time.Minute
	// agentOutputTail is how much command output an error reports.
	agentOutputTail = 2 << 10
	// agentProbeTmpfs mirrors the scan's /tmp: HOME=/tmp and noexec.
	agentProbeTmpfs = "/tmp:rw,noexec,nosuid,size=64m"

	// agentCASource is the runner image's CA bundle (Debian's ca-certificates).
	agentCASource = "/etc/ssl/certs/ca-certificates.crt"
	// agentCAPath is where the layer puts that bundle. A scrutineer-owned path
	// leaves the maintainer's own system trust store alone.
	agentCAPath = "/usr/local/share/scrutineer/ca-certificates.crt"
)

// agentCopy is one path copied from the runner image into the layer.
type agentCopy struct{ src, dst string }

// agentLayer is what one backend needs on top of an arbitrary base image to
// start. It mirrors where Dockerfile.runner installs each CLI. System
// libraries are deliberately not copied: a base that lacks one, such as
// libstdc++ for the bun based CLIs or glibc on a musl base, makes the startup
// probe fail and verify falls back to the runner image.
type agentLayer struct {
	copies []agentCopy
	// env lists extra ENV assignments, beside the CA variable below.
	env []string
	// caEnv names the variable that points this CLI at agentCAPath.
	caEnv string
}

// agentLayerFor returns the layer for a backend binary, or an error when the
// backend has no layer. The CA variables are the ones each CLI documents or
// its runtime honours: NODE_EXTRA_CA_CERTS adds to the built-in roots for the
// node and bun based CLIs, CODEX_CA_CERTIFICATE is codex's own override and
// agy takes SSL_CERT_FILE, which replaces its roots with the bundle.
func agentLayerFor(binary string) (agentLayer, error) {
	bin := func(name string) agentCopy { return agentCopy{"/usr/local/bin/" + name, "/usr/local/bin/" + name} }
	switch binary {
	case "claude":
		return agentLayer{copies: []agentCopy{bin("claude")}, caEnv: "NODE_EXTRA_CA_CERTS"}, nil
	case "codex":
		return agentLayer{copies: []agentCopy{bin("codex"), bin("codex-code-mode-host")}, caEnv: "CODEX_CA_CERTIFICATE"}, nil
	case "opencode":
		return agentLayer{copies: []agentCopy{bin("opencode")}, caEnv: "NODE_EXTRA_CA_CERTS"}, nil
	case "copilot":
		// The binary unpacks into COPILOT_PKG_CACHE_HOME on first run. The
		// runner unpacked it at build time because /tmp is noexec.
		return agentLayer{
			copies: []agentCopy{bin("copilot"), {"/usr/local/lib/copilot", "/usr/local/lib/copilot"}},
			env:    []string{"COPILOT_PKG_CACHE_HOME=/usr/local/lib/copilot"},
			caEnv:  "NODE_EXTRA_CA_CERTS",
		}, nil
	case "agy":
		return agentLayer{copies: []agentCopy{bin("agy")}, caEnv: "SSL_CERT_FILE"}, nil
	}
	return agentLayer{}, fmt.Errorf("no agent layer for the %q backend", binary)
}

// agentDockerfile renders the layer Dockerfile. The images are named by local
// tag: BuildKit reads a bare sha256 image id as a Docker Hub repository and
// fails to pull it. The ids go into the cache key instead (agentImageKey). There
// is no RUN step, so no maintainer code executes while it builds. The
// maintainer's ENTRYPOINT and CMD are cleared because the scan appends the agent
// argv to the image. /usr/local/bin is added to PATH for the same reason.
func agentDockerfile(maintainerRef, runnerRef string, l agentLayer) string {
	var sb strings.Builder
	sb.WriteString("FROM " + maintainerRef + "\n")
	for _, c := range l.copies {
		sb.WriteString("COPY --from=" + runnerRef + " " + c.src + " " + c.dst + "\n")
	}
	sb.WriteString("COPY --from=" + runnerRef + " " + agentCASource + " " + agentCAPath + "\n")
	for _, e := range append([]string{"PATH=$PATH:/usr/local/bin", l.caEnv + "=" + agentCAPath}, l.env...) {
		sb.WriteString("ENV " + e + "\n")
	}
	sb.WriteString("ENTRYPOINT []\nCMD []\n")
	return sb.String()
}

// agentImageKey hashes the rendered Dockerfile (the backend's paths and
// variables) with the ids both tags resolved to, so a moved tag rebuilds.
func agentImageKey(dockerfile, maintainerID, runnerID string) string {
	sum := sha256.Sum256([]byte(dockerfile + "\n" + maintainerID + "\n" + runnerID))
	return hex.EncodeToString(sum[:])[:24]
}

// agentBuildArgs builds the layer from a Dockerfile on stdin. The network is
// off and nothing is pulled, so the build touches only local images.
func agentBuildArgs(tag string, repositoryID uint, contextDir string) []string {
	return []string{"build", "--network", "none", "--pull=false",
		"--label", fmt.Sprintf("%s=%d", dockerfileAgentRepoLabel, repositoryID),
		"-t", tag, "-f", "-", "--", contextDir}
}

// agentProbeArgs starts the agent image with the hardening a scan gets and
// asks the backend for its version, so a binary that cannot start on this base
// is found before the scan.
func agentProbeArgs(rt ContainerRuntime, name, image, binary string) []string {
	args := runtimeRunArgs(rt, "--rm", "--name", name, "--network", "none", "--cap-drop", "ALL")
	args = append(args, containerUserArgs()...)
	args = append(args, "-e", "HOME=/tmp", "--tmpfs", agentProbeTmpfs, "--read-only")
	if supportsNoNewPrivileges(rt) {
		args = append(args, "--security-opt", "no-new-privileges")
	}
	return append(args, "--", image, binary, "--version")
}

// runtime runs one runtime command and returns its output.
func (b *DockerfileBuilder) runtime(ctx context.Context, stdin string, args ...string) (stdout, stderr []byte, err error) {
	if b.runCmd != nil {
		return b.runCmd(ctx, stdin, args...)
	}
	cmd := exec.CommandContext(ctx, b.bin(), args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// AgentImage layers the selected agent CLI onto the maintainer image and
// returns the tag of the result. The CLI is copied from the runner image, the
// way the registry's tools/check installs Claude Code into its built image.
// The layer build has no RUN step and no network, so no maintainer code runs
// in it. The result is cached. A startup probe under the scan's hardening
// proves the CLI starts on this base. The caller falls back to the runner
// image when it returns an error.
func (b *DockerfileBuilder) AgentImage(ctx context.Context, repositoryID uint, maintainerTag string, h Harness, emit func(Event)) (string, error) {
	layer, err := agentLayerFor(h.Binary())
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, agentImageTimeout)
	defer cancel()
	maintainerID, err := b.imageID(ctx, maintainerTag)
	if err != nil {
		return "", fmt.Errorf("maintainer image %s: %w", maintainerTag, err)
	}
	runnerID, err := b.imageID(ctx, b.RunnerImage)
	if err != nil {
		return "", fmt.Errorf("runner image %s: %w", b.RunnerImage, err)
	}
	dockerfile := agentDockerfile(maintainerTag, b.RunnerImage, layer)
	tag := dockerfileAgentImageRepo + ":" + agentImageKey(dockerfile, maintainerID, runnerID)
	unlock, err := b.lockRepository(ctx, repositoryID)
	if err != nil {
		return "", fmt.Errorf("wait for this repository's other build: %w", err)
	}
	defer unlock()
	id, err := b.imageID(ctx, tag)
	if err != nil {
		emit(Event{Kind: KindText, Text: "oss-scanner: adding " + h.Binary() + " to the built image as " + tag})
		if err := b.buildAgentImage(ctx, repositoryID, tag, dockerfile); err != nil {
			return "", err
		}
		if id, err = b.imageID(ctx, tag); err != nil {
			return "", err
		}
		b.pruneOlderImages(dockerfileAgentRepoLabel, repositoryID, tag)
	}
	if err := b.probeAgentImage(ctx, tag, id, h.Binary()); err != nil {
		return "", err
	}
	return tag, nil
}

func (b *DockerfileBuilder) buildAgentImage(ctx context.Context, repositoryID uint, tag, dockerfile string) error {
	empty, err := os.MkdirTemp("", "scrutineer-agent-context-")
	if err != nil {
		return fmt.Errorf("create agent layer context: %w", err)
	}
	defer func() { _ = os.RemoveAll(empty) }()
	stdout, stderr, err := b.runtime(ctx, dockerfile, agentBuildArgs(tag, repositoryID, empty)...)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("agent layer build ran out of time: %w", err)
		}
		return fmt.Errorf("agent layer build: %w: %s", err, strings.TrimSpace(tailString(string(stderr)+string(stdout), agentOutputTail)))
	}
	return nil
}

// probeAgentImage runs `<binary> --version` in the agent image. A success is
// cached by image id. A failure is not, so a fixed base is probed again.
func (b *DockerfileBuilder) probeAgentImage(ctx context.Context, tag, id, binary string) error {
	key := b.bin() + " " + id + " " + binary
	if _, ok := b.probed.Load(key); ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, backendVersionTimeout)
	defer cancel()
	name := "scrutineer-agent-probe-" + randomProbeID()
	stdout, stderr, err := b.runtime(ctx, "", agentProbeArgs(b.Runtime, name, tag, binary)...)
	if err != nil {
		// Killing the runtime CLI on timeout leaves a --rm container running.
		cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), backendProbeCleanupTimeout)
		defer cancelCleanup()
		_, _, _ = b.runtime(cleanupCtx, "", "rm", "--force", name)
		reason := "exited at startup"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = "did not answer within " + backendVersionTimeout.String()
		}
		return fmt.Errorf("%s %s in the maintainer image (%w): %s", binary, reason, err,
			strings.TrimSpace(tailString(string(stderr)+string(stdout), agentOutputTail)))
	}
	b.probed.Store(key, true)
	return nil
}
