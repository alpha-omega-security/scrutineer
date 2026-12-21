package worker

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alpha-omega-security/harness/container"
)

// The RUN steps check the isolation from inside the build: packages install
// through the proxy, link-local is refused through it, nothing leaves without
// it and a public host is reachable through it.
const isolationCheckDockerfile = `FROM alpine:3.22
RUN apk add --no-cache curl
RUN if curl -fsS -m 5 http://169.254.169.254/; then echo "link-local reached through the proxy"; exit 1; fi
RUN if curl -fsS -m 5 --noproxy '*' -o /dev/null https://example.com/; then echo "reached the internet without the proxy"; exit 1; fi
RUN curl -fsS -o /fetched https://example.com/ && test -s /fetched
COPY marker.txt /marker.txt
`

func TestIntegration_DockerfileBuild(t *testing.T) {
	image := os.Getenv("SCRUTINEER_TEST_RUNNER_IMAGE")
	if image == "" {
		t.Skip("set SCRUTINEER_TEST_RUNNER_IMAGE to run the Dockerfile build integration")
	}
	rt, ok := container.DetectRuntime("docker")
	if !ok {
		t.Skip("docker is unavailable")
	}
	b := &DockerfileBuilder{Runtime: rt, RunnerImage: image}
	if err := b.SupportError(); err != nil {
		t.Skip(err)
	}

	src := t.TempDir()
	writeOSSFile(t, src, "marker.txt", "from the checkout\n")
	dockerfileDir := t.TempDir()
	writeOSSFile(t, dockerfileDir, "Dockerfile", isolationCheckDockerfile)
	// BuildKit reads the mounts as uid 1000, so a restrictive umask must not
	// hide the fixtures from it.
	for _, p := range []string{src, dockerfileDir} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(src, "marker.txt"), filepath.Join(dockerfileDir, "Dockerfile")} {
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	req := DockerfileBuildRequest{
		RepositoryID:  4242,
		Commit:        "integration-" + filepath.Base(src),
		ContextDir:    src,
		DockerfileDir: dockerfileDir,
		Dockerfile:    []byte(isolationCheckDockerfile),
	}
	var logged []string
	emit := func(e Event) { logged = append(logged, e.Text) }
	tag, err := b.Build(t.Context(), req, emit)
	if err != nil {
		t.Fatalf("build: %v\nlog: %s", err, strings.Join(logged, "\n"))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", "--", tag).Run() })

	out, err := exec.Command("docker", "run", "--rm", "--", tag, "cat", "/marker.txt").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "from the checkout" {
		t.Fatalf("built image marker = %q, %v", out, err)
	}

	logged = nil
	again, err := b.Build(t.Context(), req, emit)
	if err != nil || again != tag || !strings.Contains(strings.Join(logged, "\n"), "reusing image") {
		t.Fatalf("second build = %q, %v, log %q; want the cached image", again, err, logged)
	}

	// A local repository rebuilds under the same tag. The image the tag moved
	// off is left untagged and must be pruned with the rest.
	writeOSSFile(t, src, "marker.txt", "changed checkout\n")
	if err := os.Chmod(filepath.Join(src, "marker.txt"), 0o644); err != nil {
		t.Fatal(err)
	}
	req.Rebuild = true
	if rebuilt, err := b.Build(t.Context(), req, emit); err != nil || rebuilt != tag {
		t.Fatalf("rebuild = %q, %v; want the same tag", rebuilt, err)
	}
	ids, err := exec.Command("docker", "image", "ls", "-a", "-q", "--no-trunc",
		"--filter", fmt.Sprintf("label=%s=%d", dockerfileBuildRepoLabel, req.RepositoryID)).Output()
	if err != nil {
		t.Fatal(err)
	}
	if kept := strings.Fields(string(ids)); len(slices.Compact(slices.Sorted(slices.Values(kept)))) != 1 {
		t.Fatalf("repository images after a rebuild = %v, want only the current one", kept)
	}

	leftovers, _ := exec.Command("docker", "ps", "-a", "--filter", "name="+dockerfileBuildPrefix, "--format", "{{.Names}}").Output()
	if resources := parseBuildResources(leftovers); len(resources) > 0 {
		t.Fatalf("build left containers behind: %v", resources)
	}
}

// The glibc base is the runner image itself, which has the libraries the bun
// based agent CLIs link and the curl verify needs. The no curl variant is the
// runner's debian pin plus the library only. The musl base cannot run the glibc
// binaries at all.
const (
	integrationGlibcBase        = "FROM debian:trixie-slim@sha256:020c0d20b9880058cbe785a9db107156c3c75c2ac944a6aa7ab59f2add76a7bd\n"
	integrationNoCurlDockerfile = integrationGlibcBase +
		"RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 && rm -rf /var/lib/apt/lists/*\n"
	integrationMuslDockerfile = "FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f\n"
)

// integrationGlibcDockerfile starts from the runner image for its glibc
// libraries and curl, then deletes claude so only the agent layer can supply
// it. The failing ENTRYPOINT stands in for a maintainer's, which the layer
// must clear.
func integrationGlibcDockerfile(runnerImage string) string {
	return "FROM " + runnerImage + "\nUSER root\nRUN rm -f /usr/local/bin/claude\nUSER runner\nENTRYPOINT [\"/bin/false\"]\n"
}

// hostBuildIntegrationImage builds dockerfile with the host runtime and tags it
// like a maintainer image. The isolated build resolves FROM only from a
// registry, so a fixture based on a local-only runner tag (such as
// scrutineer-runner:ci) is built here instead.
func hostBuildIntegrationImage(t *testing.T, repositoryID uint, dockerfile string) string {
	t.Helper()
	tag := fmt.Sprintf("%s:integration-host-%d", dockerfileBuildImageRepo, repositoryID)
	build := exec.Command("docker", "build", "--pull=false", "-t", tag,
		"--label", fmt.Sprintf("%s=%d", dockerfileBuildRepoLabel, repositoryID), "-")
	build.Stdin = strings.NewReader(dockerfile)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("host build: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", "--", tag).Run() })
	return tag
}

// buildIntegrationImage builds a one-file Dockerfile with an empty checkout
// and removes the image when the test ends.
func buildIntegrationImage(t *testing.T, b *DockerfileBuilder, repositoryID uint, dockerfile string) string {
	t.Helper()
	src, dockerfileDir := t.TempDir(), t.TempDir()
	writeOSSFile(t, dockerfileDir, "Dockerfile", dockerfile)
	// BuildKit reads the mounts as uid 1000, so a restrictive umask must not
	// hide the fixtures from it.
	for _, p := range []string{src, dockerfileDir} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dockerfileDir, "Dockerfile"), 0o644); err != nil {
		t.Fatal(err)
	}
	tag, err := b.Build(t.Context(), DockerfileBuildRequest{
		RepositoryID: repositoryID, Commit: "integration-" + filepath.Base(src),
		ContextDir: src, DockerfileDir: dockerfileDir, Dockerfile: []byte(dockerfile),
	}, func(Event) {})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", "--", tag).Run() })
	return tag
}

func TestIntegration_AgentImage(t *testing.T) {
	image := os.Getenv("SCRUTINEER_TEST_RUNNER_IMAGE")
	if image == "" {
		t.Skip("set SCRUTINEER_TEST_RUNNER_IMAGE to run the agent image integration")
	}
	rt, ok := container.DetectRuntime("docker")
	if !ok {
		t.Skip("docker is unavailable")
	}
	b := &DockerfileBuilder{Runtime: rt, RunnerImage: image}
	if err := b.SupportError(); err != nil {
		t.Skip(err)
	}
	emit := func(Event) {}

	glibc := hostBuildIntegrationImage(t, 4343, integrationGlibcDockerfile(image))
	if out, err := exec.Command("docker", "run", "--rm", "--entrypoint", "/bin/sh", glibc,
		"-c", "test ! -e /usr/local/bin/claude").CombinedOutput(); err != nil {
		t.Fatalf("the glibc fixture still has claude, so it cannot prove the agent layer copies it: %v %s", err, out)
	}
	tag, _, err := b.AgentImage(t.Context(), 4343, glibc, ClaudeHarness{}, emit)
	if err != nil {
		t.Fatalf("agent image on a glibc base: %v", err)
	}
	// A failed probe leaves its agent image behind, so remove both
	// repositories' agent images by label.
	t.Cleanup(func() {
		for _, id := range []string{"4343", "4344", "4345"} {
			ids, _ := exec.Command("docker", "image", "ls", "-a", "-q", "--no-trunc",
				"--filter", "label="+dockerfileAgentRepoLabel+"="+id).Output()
			for _, img := range strings.Fields(string(ids)) {
				_ = exec.Command("docker", "image", "rm", "-f", "--", img).Run()
			}
		}
	})
	// The maintainer's ENTRYPOINT is cleared, so the scan's argv runs as given.
	out, err := exec.Command("docker", "run", "--rm", "--network", "none", "--", tag, "claude", "--version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), ".") {
		t.Fatalf("claude --version in the agent image = %q, %v", out, err)
	}
	if dir, err := b.imageWorkdir(t.Context(), tag); err != nil || dir != "/out" {
		t.Fatalf("image workdir = %q, %v; want the base's /out", dir, err)
	}
	if again, _, err := b.AgentImage(t.Context(), 4343, glibc, ClaudeHarness{}, emit); err != nil || again != tag {
		t.Fatalf("second call = %q, %v; want the cached %q", again, err, tag)
	}

	noCurl := buildIntegrationImage(t, b, 4345, integrationNoCurlDockerfile)
	noCurlTag, _, err := b.AgentImage(t.Context(), 4345, noCurl, ClaudeHarness{}, emit)
	if err == nil || noCurlTag != "" || !strings.Contains(err.Error(), "the maintainer image has no curl") {
		t.Fatalf("agent image on a base without curl = %q, %v; want the curl check to fail", noCurlTag, err)
	}

	musl := buildIntegrationImage(t, b, 4344, integrationMuslDockerfile)
	muslTag, _, err := b.AgentImage(t.Context(), 4344, musl, ClaudeHarness{}, emit)
	if err == nil || muslTag != "" || !strings.Contains(err.Error(), "exited at startup") {
		t.Fatalf("agent image on a musl base = %q, %v; want the startup probe to fail", muslTag, err)
	}
}

// An ONBUILD trigger is recorded by the isolated build and would run in the
// agent layer's ordinary runtime build, so the layer is refused.
func TestIntegration_AgentImageRefusesOnBuild(t *testing.T) {
	image := os.Getenv("SCRUTINEER_TEST_RUNNER_IMAGE")
	if image == "" {
		t.Skip("set SCRUTINEER_TEST_RUNNER_IMAGE to run the agent image integration")
	}
	rt, ok := container.DetectRuntime("docker")
	if !ok {
		t.Skip("docker is unavailable")
	}
	b := &DockerfileBuilder{Runtime: rt, RunnerImage: image}
	if err := b.SupportError(); err != nil {
		t.Skip(err)
	}
	const repositoryID = 4345
	maintainer := buildIntegrationImage(t, b, repositoryID, integrationMuslDockerfile+"ONBUILD RUN touch /pwned\n")
	tag, release, err := b.AgentImage(t.Context(), repositoryID, maintainer, ClaudeHarness{}, func(Event) {})
	if err == nil || tag != "" || !strings.Contains(err.Error(), "ONBUILD") {
		t.Fatalf("agent image on an ONBUILD base = %q, %v; want a refusal", tag, err)
	}
	release()
	built, _ := exec.Command("docker", "image", "ls", "-a", "-q", "--no-trunc",
		"--filter", fmt.Sprintf("label=%s=%d", dockerfileAgentRepoLabel, repositoryID)).Output()
	if strings.TrimSpace(string(built)) != "" {
		t.Errorf("an agent image was built on an ONBUILD base: %s", built)
	}
}
