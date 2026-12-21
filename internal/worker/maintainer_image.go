package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	// runtimeOutputCap bounds what one runtime command keeps of each output
	// stream while it runs. The startup probe runs untrusted code, so it must
	// not be able to grow this process's memory.
	runtimeOutputCap = 64 << 10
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

// agentDockerfile renders the layer Dockerfile. It has no RUN step, so no
// maintainer code runs in the build. Images are named by tag because BuildKit
// reads a bare sha256 id as a Docker Hub repository (the ids go into
// agentImageKey instead). ENTRYPOINT and CMD are cleared and /usr/local/bin
// leads PATH so the copied agent wins.
func agentDockerfile(maintainerRef, runnerRef string, l agentLayer) string {
	var sb strings.Builder
	sb.WriteString("FROM " + maintainerRef + "\n")
	for _, c := range l.copies {
		sb.WriteString("COPY --from=" + runnerRef + " " + c.src + " " + c.dst + "\n")
	}
	sb.WriteString("COPY --from=" + runnerRef + " " + agentCASource + " " + agentCAPath + "\n")
	for _, e := range append([]string{"PATH=/usr/local/bin:$PATH", l.caEnv + "=" + agentCAPath}, l.env...) {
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

// agentProbeArgs runs command in the agent image with the hardening a scan
// gets, so a missing or unstartable tool is found before the scan.
func agentProbeArgs(rt ContainerRuntime, name, image string, command ...string) []string {
	args := runtimeRunArgs(rt, "--rm", "--name", name, "--network", "none", "--cap-drop", "ALL")
	args = append(args, containerUserArgs()...)
	args = append(args, "-e", "HOME=/tmp", "--tmpfs", agentProbeTmpfs, "--read-only")
	if supportsNoNewPrivileges(rt) {
		args = append(args, "--security-opt", "no-new-privileges")
	}
	args = append(args, "--", image)
	return append(args, command...)
}

// runtime runs one runtime command and returns its output. The real path
// keeps only the last runtimeOutputCap bytes of each stream.
func (b *DockerfileBuilder) runtime(ctx context.Context, stdin string, args ...string) (stdout, stderr []byte, err error) {
	if b.runCmd != nil {
		return b.runCmd(ctx, stdin, args...)
	}
	return runBounded(ctx, b.bin(), stdin, args...)
}

// runBounded runs bin with bounded output collectors.
func runBounded(ctx context.Context, bin, stdin string, args ...string) (stdout, stderr []byte, err error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, errOut := &tailBuffer{limit: runtimeOutputCap}, &tailBuffer{limit: runtimeOutputCap}
	cmd.Stdout, cmd.Stderr = out, errOut
	err = cmd.Run()
	return out.buf, errOut.buf, err
}

// AgentImage layers the selected agent CLI, copied from the runner image,
// onto the maintainer image and returns the result's tag. It refuses an image
// with ONBUILD triggers and probes the result under the scan's hardening. The
// caller falls back to the runner image on error.
//
// The release function is never nil and is safe to call more than once. Until
// it is called, another build's prune leaves the image alone.
func (b *DockerfileBuilder) AgentImage(ctx context.Context, repositoryID uint, maintainerTag string, h Harness, emit func(Event)) (string, func(), error) {
	noop := func() {}
	layer, err := agentLayerFor(h.Binary())
	if err != nil {
		return "", noop, err
	}
	ctx, cancel := context.WithTimeout(ctx, agentImageTimeout)
	defer cancel()
	// The lock comes first so the ids read below name the images the layer is
	// built from, not ones another build for this repository is replacing.
	unlock, err := b.lockRepository(ctx, repositoryID)
	if err != nil {
		return "", noop, fmt.Errorf("wait for this repository's other build: %w", err)
	}
	defer unlock()
	maintainerID, err := b.imageID(ctx, maintainerTag)
	if err != nil {
		return "", noop, fmt.Errorf("maintainer image %s: %w", maintainerTag, err)
	}
	runnerID, err := b.imageID(ctx, b.RunnerImage)
	if err != nil {
		return "", noop, fmt.Errorf("runner image %s: %w", b.RunnerImage, err)
	}
	dockerfile := agentDockerfile(maintainerTag, b.RunnerImage, layer)
	tag := dockerfileAgentImageRepo + ":" + agentImageKey(dockerfile, maintainerID, runnerID)
	release := b.holdAgentImage(tag)
	id, err := b.ensureAgentImage(ctx, repositoryID, maintainerTag, tag, dockerfile, h.Binary(), emit)
	if err == nil {
		err = b.probeAgentImage(ctx, tag, id, h.Binary())
	}
	if err != nil {
		release()
		return "", noop, err
	}
	return tag, release, nil
}

// ensureAgentImage returns the id of the agent image tag, building it from the
// maintainer image when it does not exist yet.
func (b *DockerfileBuilder) ensureAgentImage(ctx context.Context, repositoryID uint, maintainerTag, tag, dockerfile, binary string, emit func(Event)) (string, error) {
	if id, err := b.imageID(ctx, tag); err == nil {
		return id, nil
	}
	if err := b.refuseOnBuild(ctx, maintainerTag); err != nil {
		return "", err
	}
	emit(Event{Kind: KindText, Text: "oss-scanner: adding " + binary + " to the built image as " + tag})
	if err := b.buildAgentImage(ctx, repositoryID, tag, dockerfile); err != nil {
		return "", err
	}
	id, err := b.imageID(ctx, tag)
	if err != nil {
		return "", err
	}
	b.pruneOlderImages(dockerfileAgentRepoLabel, repositoryID, tag)
	return id, nil
}

// refuseOnBuild returns an error when the image declares ONBUILD triggers or
// they cannot be read. The isolated build records the triggers without running
// them, but a FROM in the ordinary runtime builder would run them.
func (b *DockerfileBuilder) refuseOnBuild(ctx context.Context, image string) error {
	out, _, err := b.runtime(ctx, "", "image", "inspect", "--format", "{{json .Config.OnBuild}}", "--", image)
	if err != nil {
		return fmt.Errorf("could not read the ONBUILD triggers of %s: %w", image, err)
	}
	var triggers []string
	if err := json.Unmarshal(bytes.TrimSpace(out), &triggers); err != nil {
		return fmt.Errorf("could not read the ONBUILD triggers of %s: %w", image, err)
	}
	if len(triggers) > 0 {
		return fmt.Errorf("the built image declares ONBUILD triggers, which the agent layer build would run outside the isolated build")
	}
	return nil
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

// probeAgentImage checks that the agent starts in the agent image and that the
// image has curl, which verify uses to fetch the finding from the skill API. A
// success is cached by image id. A failure is not, so a fixed base is probed
// again.
func (b *DockerfileBuilder) probeAgentImage(ctx context.Context, tag, id, binary string) error {
	key := b.bin() + " " + id + " " + binary
	if _, ok := b.probed.Load(key); ok {
		return nil
	}
	if err := b.probeCommand(ctx, tag, binary, binary, "--version"); err != nil {
		return err
	}
	if err := b.probeCommand(ctx, tag, "curl", "/bin/sh", "-c", "command -v curl"); err != nil {
		return fmt.Errorf("the maintainer image has no curl, which verify needs to fetch the finding from the skill API: %w", err)
	}
	b.probed.Store(key, true)
	return nil
}

// probeCommand runs one command in the agent image under the probe hardening.
// what names the tool in the error, which carries the command's output tail.
func (b *DockerfileBuilder) probeCommand(ctx context.Context, tag, what string, command ...string) error {
	ctx, cancel := context.WithTimeout(ctx, backendVersionTimeout)
	defer cancel()
	name := "scrutineer-agent-probe-" + randomProbeID()
	stdout, stderr, err := b.runtime(ctx, "", agentProbeArgs(b.Runtime, name, tag, command...)...)
	if err == nil {
		return nil
	}
	// Killing the runtime CLI on timeout leaves a --rm container running.
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), backendProbeCleanupTimeout)
	defer cancelCleanup()
	_, _, _ = b.runtime(cleanupCtx, "", "rm", "--force", name)
	reason := "exited at startup"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		reason = "did not answer within " + backendVersionTimeout.String()
	}
	return fmt.Errorf("%s %s in the maintainer image (%w): %s", what, reason, err,
		strings.TrimSpace(tailString(string(stderr)+string(stdout), agentOutputTail)))
}

// imageWorkdir returns the WORKDIR of image, or "" when it sets none.
func (b *DockerfileBuilder) imageWorkdir(ctx context.Context, image string) (string, error) {
	out, _, err := b.runtime(ctx, "", "image", "inspect", "--format", "{{.Config.WorkingDir}}", "--", image)
	if err != nil {
		return "", fmt.Errorf("image inspect: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}
