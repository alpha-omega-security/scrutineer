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
