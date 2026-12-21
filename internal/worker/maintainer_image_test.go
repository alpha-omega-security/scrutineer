package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func (b *DockerfileBuilder) heldAgentTags() []string {
	b.agentMu.Lock()
	defer b.agentMu.Unlock()
	return slices.Collect(maps.Keys(b.agentHeld))
}

const (
	testMaintainerID = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testRunnerID     = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestAgentDockerfilePerBackend(t *testing.T) {
	cases := []struct {
		backend string
		binary  string
		want    []string
		not     []string
	}{
		{"claude", "claude", []string{
			"COPY --from=" + testRunnerID + " /usr/local/bin/claude /usr/local/bin/claude\n",
			"ENV NODE_EXTRA_CA_CERTS=" + agentCAPath + "\n",
		}, []string{"codex", "COPILOT"}},
		{"codex", "codex", []string{
			"COPY --from=" + testRunnerID + " /usr/local/bin/codex /usr/local/bin/codex\n",
			"COPY --from=" + testRunnerID + " /usr/local/bin/codex-code-mode-host /usr/local/bin/codex-code-mode-host\n",
			"ENV CODEX_CA_CERTIFICATE=" + agentCAPath + "\n",
		}, []string{"NODE_EXTRA_CA_CERTS"}},
		{"opencode", "opencode", []string{
			"COPY --from=" + testRunnerID + " /usr/local/bin/opencode /usr/local/bin/opencode\n",
			"ENV NODE_EXTRA_CA_CERTS=" + agentCAPath + "\n",
		}, []string{"claude", "COPILOT"}},
		{"copilot", "copilot", []string{
			"COPY --from=" + testRunnerID + " /usr/local/bin/copilot /usr/local/bin/copilot\n",
			"COPY --from=" + testRunnerID + " /usr/local/lib/copilot /usr/local/lib/copilot\n",
			"ENV COPILOT_PKG_CACHE_HOME=/usr/local/lib/copilot\n",
			"ENV NODE_EXTRA_CA_CERTS=" + agentCAPath + "\n",
		}, nil},
		{"antigravity", "agy", []string{
			"COPY --from=" + testRunnerID + " /usr/local/bin/agy /usr/local/bin/agy\n",
			"ENV SSL_CERT_FILE=" + agentCAPath + "\n",
		}, []string{"NODE_EXTRA_CA_CERTS"}},
	}
	for _, c := range cases {
		t.Run(c.backend, func(t *testing.T) { checkAgentDockerfile(t, c.backend, c.binary, c.want, c.not) })
	}
	if _, err := agentLayerFor("nope"); err == nil {
		t.Error("an unknown backend must have no layer")
	}
}

func checkAgentDockerfile(t *testing.T, backend, binary string, want, not []string) {
	t.Helper()
	h, err := HarnessByName(backend)
	if err != nil {
		t.Fatal(err)
	}
	if h.Binary() != binary {
		t.Fatalf("binary = %q, want %q", h.Binary(), binary)
	}
	layer, err := agentLayerFor(h.Binary())
	if err != nil {
		t.Fatal(err)
	}
	got := agentDockerfile(testMaintainerID, testRunnerID, layer)
	if !strings.HasPrefix(got, "FROM "+testMaintainerID+"\n") {
		t.Errorf("Dockerfile must start from the maintainer image:\n%s", got)
	}
	ca := "COPY --from=" + testRunnerID + " " + agentCASource + " " + agentCAPath + "\n"
	for _, w := range append([]string{ca, "ENTRYPOINT []\n", "CMD []\n", "ENV PATH=/usr/local/bin:$PATH\n"}, want...) {
		if !strings.Contains(got, w) {
			t.Errorf("Dockerfile missing %q:\n%s", w, got)
		}
	}
	for _, n := range not {
		if strings.Contains(got, n) {
			t.Errorf("Dockerfile has unexpected %q:\n%s", n, got)
		}
	}
	if strings.Contains(got, "RUN ") {
		t.Errorf("the layer must have no RUN step:\n%s", got)
	}
}

func TestAgentImageKeyTracksInputs(t *testing.T) {
	claude, _ := agentLayerFor("claude")
	codex, _ := agentLayerFor("codex")
	key := func(maintainer, runner string, l agentLayer) string {
		return agentImageKey(agentDockerfile("scrutineer-oss-build:m", "runner:1", l), maintainer, runner)
	}
	base := key(testMaintainerID, testRunnerID, claude)
	if again := key(testMaintainerID, testRunnerID, claude); again != base {
		t.Errorf("same inputs gave %q and %q", base, again)
	}
	for name, other := range map[string]string{
		"maintainer": key("sha256:c", testRunnerID, claude),
		"runner":     key(testMaintainerID, "sha256:c", claude),
		"backend":    key(testMaintainerID, testRunnerID, codex),
	} {
		if other == base {
			t.Errorf("changing the %s id did not change the key", name)
		}
	}
}

func TestAgentBuildArgsHaveNoNetworkAndNoPull(t *testing.T) {
	args := agentBuildArgs("scrutineer-oss-agent:k", 7, "/ctx")
	if !hasAdjacent(args, "--network", "none") || !slices.Contains(args, "--pull=false") {
		t.Errorf("build args = %v, want --network none and --pull=false", args)
	}
	if !hasAdjacent(args, "-f", "-") || !hasAdjacent(args, "-t", "scrutineer-oss-agent:k") {
		t.Errorf("build args = %v, want the Dockerfile on stdin and the tag", args)
	}
	if !hasAdjacent(args, "--label", dockerfileAgentRepoLabel+"=7") {
		t.Errorf("build args = %v, want the repository label", args)
	}
	if args[len(args)-1] != "/ctx" || args[len(args)-2] != "--" {
		t.Errorf("build args = %v, want the context last after --", args)
	}
}

func TestAgentProbeArgsKeepScanHardening(t *testing.T) {
	args := agentProbeArgs(ContainerRuntime{Bin: "docker"}, "probe-1", "scrutineer-oss-agent:k", "claude", "--version")
	for _, pair := range [][2]string{
		{"--network", "none"}, {"--cap-drop", "ALL"}, {"--security-opt", "no-new-privileges"},
		{"-e", "HOME=/tmp"}, {"--tmpfs", agentProbeTmpfs}, {"--name", "probe-1"},
	} {
		if !hasAdjacent(args, pair[0], pair[1]) {
			t.Errorf("probe args = %v, missing %s %s", args, pair[0], pair[1])
		}
	}
	for _, flag := range []string{"--rm", "--read-only"} {
		if !slices.Contains(args, flag) {
			t.Errorf("probe args = %v, missing %s", args, flag)
		}
	}
	user := containerUserArgs()
	if len(user) == 2 && !hasAdjacent(args, user[0], user[1]) {
		t.Errorf("probe args = %v, missing the runner's container user %v", args, user)
	}
	if !strings.Contains(strings.Join(args[len(args)-4:], " "), "-- scrutineer-oss-agent:k claude --version") {
		t.Errorf("probe args = %v, want the image then claude --version after --", args)
	}
	if !strings.Contains(agentProbeTmpfs, "noexec") {
		t.Error("the probe tmpfs must be noexec like the scan's")
	}
	apple := agentProbeArgs(ContainerRuntime{Bin: runtimeApple}, "p", "i", "claude", "--version")
	if slices.Contains(apple, "no-new-privileges") {
		t.Errorf("a runtime without no-new-privileges got it: %v", apple)
	}
}

// fakeRuntime scripts the runtime commands AgentImage issues.
type fakeRuntime struct {
	mu       sync.Mutex
	calls    [][]string
	stdins   []string
	ids      map[string]string // image reference to id, for images that exist
	buildErr error
	probeErr error
	// curlErr fails the `command -v curl` probe only.
	curlErr error
	// workdir is the WORKDIR image inspect reports.
	workdir string
	// imageLs is what image ls prints, for the prune tests.
	imageLs string
	// onBuild is the JSON the ONBUILD inspect returns. Empty means null.
	onBuild string
}

func (f *fakeRuntime) run(_ context.Context, stdin string, args ...string) (stdout, stderr []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args)
	f.stdins = append(f.stdins, stdin)
	switch args[0] {
	case "image":
		if args[1] == "inspect" && slices.Contains(args, "{{json .Config.OnBuild}}") {
			if f.onBuild == "" {
				return []byte("null\n"), nil, nil
			}
			return []byte(f.onBuild + "\n"), nil, nil
		}
		if args[1] == "inspect" && slices.Contains(args, "{{.Config.WorkingDir}}") {
			return []byte(f.workdir + "\n"), nil, nil
		}
		if args[1] == "inspect" {
			ref := args[len(args)-1]
			if id, ok := f.ids[ref]; ok {
				return []byte(id + "\n"), nil, nil
			}
			return nil, []byte("no such image"), errors.New("exit status 1")
		}
		if args[1] == "ls" {
			return []byte(f.imageLs), nil, nil
		}
		return nil, nil, nil
	case "build":
		if f.buildErr != nil {
			return nil, []byte("COPY failed"), f.buildErr
		}
		tag := args[slices.Index(args, "-t")+1]
		f.ids[tag] = "sha256:agent"
		return nil, nil, nil
	case "run":
		if f.curlErr != nil && slices.Contains(args, "command -v curl") {
			return nil, nil, f.curlErr
		}
		if f.probeErr != nil {
			return nil, []byte("exec format error"), f.probeErr
		}
		return []byte("2.1.346\n"), nil, nil
	}
	return nil, nil, nil
}

func (f *fakeRuntime) count(first string) int {
	n := 0
	for _, c := range f.calls {
		if c[0] == first {
			n++
		}
	}
	return n
}

func newFakeAgentBuilder(f *fakeRuntime) *DockerfileBuilder {
	f.ids = map[string]string{"scrutineer-oss-build:m": testMaintainerID, "runner:1": testRunnerID}
	return &DockerfileBuilder{Runtime: ContainerRuntime{Bin: "docker", Version: "28.0.0"}, RunnerImage: "runner:1", runCmd: f.run}
}

func TestAgentImageBuildsProbesAndCaches(t *testing.T) {
	f := &fakeRuntime{}
	b := newFakeAgentBuilder(f)
	var logged []string
	emit := func(e Event) { logged = append(logged, e.Text) }

	tag, _, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, emit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tag, dockerfileAgentImageRepo+":") {
		t.Fatalf("tag = %q", tag)
	}
	if f.count("build") != 1 || f.count("run") != 2 {
		t.Fatalf("calls = %v, want one build and two probes", f.calls)
	}
	var probes [][]string
	for i, c := range f.calls {
		if c[0] == "run" {
			probes = append(probes, c)
			checkProbeHardening(t, c)
		}
		if c[0] != "build" {
			continue
		}
		if !hasAdjacent(c, "--network", "none") || !slices.Contains(c, "--pull=false") {
			t.Errorf("build call = %v", c)
		}
		want := agentDockerfile("scrutineer-oss-build:m", "runner:1", mustLayer(t, "claude"))
		if f.stdins[i] != want {
			t.Errorf("Dockerfile on stdin = %q, want %q", f.stdins[i], want)
		}
	}

	if len(probes) != 2 || !strings.HasSuffix(strings.Join(probes[0], " "), tag+" claude --version") ||
		!strings.HasSuffix(strings.Join(probes[1], " "), tag+" /bin/sh -c command -v curl") {
		t.Errorf("probes = %v, want claude --version then the curl check", probes)
	}

	again, _, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, emit)
	if err != nil || again != tag {
		t.Fatalf("second call = %q, %v; want %q", again, err, tag)
	}
	if f.count("build") != 1 || f.count("run") != 2 {
		t.Errorf("a cached agent image and probe were repeated: %v", f.calls)
	}

	other, _, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", CodexHarness{}, emit)
	if err != nil || other == tag {
		t.Fatalf("codex = %q, %v; want a separate image from %q", other, err, tag)
	}
}

func checkProbeHardening(t *testing.T, probe []string) {
	t.Helper()
	for _, pair := range [][2]string{{"--network", "none"}, {"--cap-drop", "ALL"}, {"--security-opt", "no-new-privileges"}, {"--tmpfs", agentProbeTmpfs}} {
		if !hasAdjacent(probe, pair[0], pair[1]) {
			t.Errorf("probe %v is missing %s %s", probe, pair[0], pair[1])
		}
	}
	if !slices.Contains(probe, "--read-only") {
		t.Errorf("probe %v is not read-only", probe)
	}
}

func mustLayer(t *testing.T, binary string) agentLayer {
	t.Helper()
	l, err := agentLayerFor(binary)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAgentImageErrors(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*fakeRuntime)
		h      Harness
		want   string
		builds int
		probes int
	}{
		{"layer build fails", func(f *fakeRuntime) { f.buildErr = errors.New("exit status 1") }, ClaudeHarness{}, "agent layer build: exit status 1: COPY failed", 1, 0},
		{"agent exits at startup", func(f *fakeRuntime) { f.probeErr = errors.New("exit status 127") }, ClaudeHarness{}, "claude exited at startup", 1, 1},
		{"no curl", func(f *fakeRuntime) { f.curlErr = errors.New("exit status 1") }, ClaudeHarness{}, "the maintainer image has no curl, which verify needs to fetch the finding from the skill API", 1, 2},
		{"missing maintainer image", func(f *fakeRuntime) { delete(f.ids, "scrutineer-oss-build:m") }, ClaudeHarness{}, "maintainer image scrutineer-oss-build:m", 0, 0},
		{"missing runner image", func(f *fakeRuntime) { delete(f.ids, "runner:1") }, ClaudeHarness{}, "runner image runner:1", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRuntime{}
			b := newFakeAgentBuilder(f)
			c.setup(f)
			tag, _, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", c.h, noEmit)
			if err == nil || !strings.Contains(err.Error(), c.want) || tag != "" {
				t.Fatalf("got %q, %v; want an error containing %q", tag, err, c.want)
			}
			if f.count("build") != c.builds || f.count("run") != c.probes {
				t.Errorf("calls = %v, want %d build and %d probe", f.calls, c.builds, c.probes)
			}
		})
	}
	// A failed probe removes the container and is not cached.
	f := &fakeRuntime{probeErr: errors.New("exit status 127")}
	b := newFakeAgentBuilder(f)
	_, _, _ = b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit)
	if f.count("rm") != 1 {
		t.Errorf("calls = %v, want the probe container removed", f.calls)
	}
	f.probeErr = nil
	if _, _, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit); err != nil {
		t.Errorf("a fixed base must probe again: %v", err)
	}
}

func TestPruneTargetsLeavesOtherRepositoryImages(t *testing.T) {
	out := []byte(strings.Join([]string{
		"sha256:build\tscrutineer-oss-build:keep",
		"sha256:agent\tscrutineer-oss-agent:k",
		"sha256:old\tscrutineer-oss-build:old",
		"",
	}, "\n"))
	tags, ids := pruneTargets(out, "sha256:build", "scrutineer-oss-build:keep", nil)
	if !slices.Equal(tags, []string{"scrutineer-oss-build:old"}) || !slices.Equal(ids, []string{"sha256:old"}) {
		t.Errorf("tags = %v, ids = %v; the agent image must be left to its own prune", tags, ids)
	}
	tags, ids = pruneTargets(out, "sha256:agent", "scrutineer-oss-agent:k", nil)
	if len(tags) != 0 || len(ids) != 0 {
		t.Errorf("agent prune: tags = %v, ids = %v", tags, ids)
	}
}

// The wiring: a failure anywhere leaves the job on the runner image and logs
// why. Success returns the agent image.
func TestMaintainerScanImage(t *testing.T) {
	run := func(t *testing.T, f *fakeRuntime, runner SkillRunner, sj SkillJob) (string, string) {
		t.Helper()
		w := &Worker{Runner: runner, DockerfileBuilder: newFakeAgentBuilder(f)}
		var logged []string
		got, release := w.maintainerScanImage(t.Context(), 9, sj, "scrutineer-oss-build:m", func(e Event) { logged = append(logged, e.Text) })
		release()
		return got, strings.Join(logged, "\n")
	}
	const fallback = "oss-scanner: verify runs in the runner image: "
	container := ContainerRunner{Image: "runner:1"}
	verify := SkillJob{Name: verifySkillName}

	t.Run("success", func(t *testing.T) {
		got, log := run(t, &fakeRuntime{}, container, verify)
		if !strings.HasPrefix(got, dockerfileAgentImageRepo+":") || strings.Contains(log, fallback) {
			t.Fatalf("image = %q, log = %q", got, log)
		}
	})
	t.Run("layer build fails", func(t *testing.T) {
		got, log := run(t, &fakeRuntime{buildErr: errors.New("exit status 1")}, container, verify)
		if got != "" || !strings.Contains(log, fallback+"agent layer build") {
			t.Fatalf("image = %q, log = %q", got, log)
		}
	})
	t.Run("probe fails", func(t *testing.T) {
		got, log := run(t, &fakeRuntime{probeErr: errors.New("exit status 127")}, container, verify)
		if got != "" || !strings.Contains(log, fallback+"claude exited at startup") {
			t.Fatalf("image = %q, log = %q", got, log)
		}
		if strings.Count(log, fallback) != 1 {
			t.Errorf("want one fallback line, log = %q", log)
		}
	})
	t.Run("not a container runner", func(t *testing.T) {
		got, log := run(t, &fakeRuntime{}, fakeRunner{}, verify)
		if got != "" || !strings.Contains(log, "verify does not run in a container") || strings.Contains(log, fallback) {
			t.Fatalf("image = %q, log = %q", got, log)
		}
	})
	t.Run("verify runs on the host", func(t *testing.T) {
		split := HostSplitRunner{Container: container, Host: fakeRunner{}, HostSkills: []string{verifySkillName}}
		got, log := run(t, &fakeRuntime{}, split, verify)
		if got != "" {
			t.Fatalf("image = %q for a host skill", got)
		}
		// A host run must not claim it runs in the runner image.
		if !strings.Contains(log, "verify runs on the host (host_skills)") || strings.Contains(log, fallback) {
			t.Errorf("log = %q, want the host message and no runner image claim", log)
		}
		split.HostSkills = nil
		if got, _ := run(t, &fakeRuntime{}, split, verify); got == "" {
			t.Fatal("a split runner whose container side runs verify should get the image")
		}
	})
	t.Run("the skill needs a profile or commands", func(t *testing.T) {
		for _, sj := range []SkillJob{
			{Name: verifySkillName, RequiresProfile: "python"},
			{Name: verifySkillName, RequiresCommands: []string{"semgrep"}},
			{Name: verifySkillName, RequiresFeatures: []string{"x"}},
		} {
			f := &fakeRuntime{}
			if got, log := run(t, f, container, sj); got != "" || !strings.Contains(log, fallback) || len(f.calls) != 0 {
				t.Fatalf("job %+v: image = %q, log = %q, calls = %v", sj, got, log, f.calls)
			}
		}
	})
}

// RunSkill's image selection: the agent container runs sj.Image and skips
// profile resolution. Everything else keeps the runner image.
func TestResolveScanImagesUsesJobImage(t *testing.T) {
	d := ContainerRunner{Image: "runner:1", ProfilesDir: t.TempDir()}
	d.detectProfile = func(context.Context, ContainerRuntime, string, string, bool) Profile {
		t.Error("profile detection ran for a job with an image")
		return Profile{}
	}
	profile, runnerImage, scanImage, err := d.resolveScanImages(t.Context(), SkillJob{Image: "scrutineer-oss-agent:k"}, t.TempDir(), noEmit)
	if err != nil || profile != ossScannerProfile || runnerImage != "runner:1" || scanImage != "scrutineer-oss-agent:k" {
		t.Fatalf("got %q, %q, %q, %v", profile, runnerImage, scanImage, err)
	}

	d.detectProfile = nil
	_, runnerImage, scanImage, err = d.resolveScanImages(t.Context(), SkillJob{Profile: "default"}, t.TempDir(), noEmit)
	if err != nil || runnerImage != "runner:1" || scanImage != "runner:1" {
		t.Fatalf("without an image: %q, %q, %v", runnerImage, scanImage, err)
	}

	// The scan container takes the job image. The sidecar stays on the runner.
	run := d.buildRunArgsForProvider("/work/abs", "scrutineer-oss-agent:k", hardenedNet{}, "", opencodeProvider{}, "/work")
	if run[len(run)-1] != "scrutineer-oss-agent:k" || run[len(run)-2] != "--" {
		t.Errorf("scan args end %v, want the job image", run[len(run)-2:])
	}
	sidecar := d.proxySidecarRunArgs("p", "n")
	if !slices.Contains(sidecar, "runner:1") || slices.Contains(sidecar, "scrutineer-oss-agent:k") {
		t.Errorf("sidecar args = %v, want the runner image", sidecar)
	}
	for _, flag := range []string{"--cap-drop", "--tmpfs"} {
		if !slices.Contains(run, flag) {
			t.Errorf("scan args lost %s: %v", flag, run)
		}
	}
}

const pruneListing = "sha256:new\tscrutineer-oss-agent:new\n" +
	"sha256:old\tscrutineer-oss-agent:old\n" +
	"sha256:gone\t<none>:<none>\n"

// pruneBuilder returns a builder whose runtime would fail if pruning reached
// the real docker, so every command has to go through the seam.
func pruneBuilder(f *fakeRuntime) *DockerfileBuilder {
	f.ids = map[string]string{"scrutineer-oss-agent:new": "sha256:new"}
	f.imageLs = pruneListing
	return &DockerfileBuilder{Runtime: ContainerRuntime{Bin: "/nonexistent/docker"}, runCmd: f.run}
}

func TestPruneOlderImagesUsesRuntimeSeam(t *testing.T) {
	f := &fakeRuntime{}
	b := pruneBuilder(f)
	b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
	want := [][]string{
		{"image", "inspect", "--format", "{{.Id}}", "--", "scrutineer-oss-agent:new"},
		{"image", "ls", "-a", "--no-trunc", "--filter", "label=" + dockerfileAgentRepoLabel + "=9", "--format", "{{.ID}}\t{{.Repository}}:{{.Tag}}"},
		{"image", "rm", "--", "scrutineer-oss-agent:old"},
		{"image", "rm", "--", "sha256:old"},
		{"image", "rm", "--", "sha256:gone"},
	}
	if !slices.EqualFunc(f.calls, want, slices.Equal) {
		t.Errorf("calls = %v\nwant %v", f.calls, want)
	}
}

func TestPruneLeavesHeldAgentImage(t *testing.T) {
	removed := func(f *fakeRuntime) []string {
		var refs []string
		for _, c := range f.calls {
			if c[1] == "rm" {
				refs = append(refs, c[3])
			}
		}
		return refs
	}
	f := &fakeRuntime{}
	b := pruneBuilder(f)
	first := b.holdAgentImage("scrutineer-oss-agent:old")
	second := b.holdAgentImage("scrutineer-oss-agent:old")
	b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
	if got := removed(f); !slices.Equal(got, []string{"sha256:gone"}) {
		t.Errorf("removed %v while the image was in use, want only the untagged one", got)
	}

	// Two holders: the image stays until the last one lets go.
	first()
	first()
	f.calls = nil
	b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
	if got := removed(f); !slices.Equal(got, []string{"sha256:gone"}) {
		t.Errorf("removed %v with one holder left", got)
	}
	second()
	f.calls = nil
	b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
	if got := removed(f); !slices.Equal(got, []string{"scrutineer-oss-agent:old", "sha256:old", "sha256:gone"}) {
		t.Errorf("removed %v after release, want the old image gone", got)
	}
}

func TestAgentImageHoldsUntilRelease(t *testing.T) {
	f := &fakeRuntime{}
	b := newFakeAgentBuilder(f)
	tag, release, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.heldAgentTags(); !slices.Equal(got, []string{tag}) {
		t.Fatalf("held = %v, want %q", got, tag)
	}
	release()
	release()
	if got := b.heldAgentTags(); len(got) != 0 {
		t.Errorf("held after release = %v", got)
	}
	// A failed call holds nothing and hands back a callable release.
	f.probeErr = errors.New("exit status 127")
	f.ids = map[string]string{"scrutineer-oss-build:m": testMaintainerID, "runner:1": testRunnerID}
	b2 := newFakeAgentBuilder(f)
	_, rel, err := b2.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", CodexHarness{}, noEmit)
	if err == nil || rel == nil {
		t.Fatalf("err = %v, release nil = %v", err, rel == nil)
	}
	rel()
	if got := b2.heldAgentTags(); len(got) != 0 {
		t.Errorf("held after a failure = %v", got)
	}
}

func TestAgentImageRefusesOnBuildTriggers(t *testing.T) {
	f := &fakeRuntime{onBuild: `["RUN echo x"]`}
	b := newFakeAgentBuilder(f)
	tag, _, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit)
	if err == nil || !strings.Contains(err.Error(), "ONBUILD triggers") || tag != "" {
		t.Fatalf("got %q, %v; want an ONBUILD refusal", tag, err)
	}
	if f.count("build") != 0 || f.count("run") != 0 {
		t.Errorf("calls = %v, want no build or probe", f.calls)
	}
	for _, onBuild := range []string{"null", "[]"} {
		f := &fakeRuntime{onBuild: onBuild}
		if _, _, err := newFakeAgentBuilder(f).AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit); err != nil || f.count("build") != 1 {
			t.Errorf("onBuild %s: err = %v, calls = %v; want a build", onBuild, err, f.calls)
		}
	}
	// An unreadable answer fails closed.
	f = &fakeRuntime{onBuild: "not json"}
	if _, _, err := newFakeAgentBuilder(f).AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit); err == nil || f.count("build") != 0 {
		t.Errorf("err = %v, calls = %v; want a refusal without a build", err, f.calls)
	}
}

// The real runtime path keeps only the tail of each stream while the command
// runs. sh stands in for the runtime binary.
func TestRuntimeBoundsOutput(t *testing.T) {
	b := &DockerfileBuilder{Runtime: ContainerRuntime{Bin: "sh"}}
	script := "yes out | head -c 5000000; yes err | head -c 5000000 >&2; printf END"
	stdout, stderr, err := b.runtime(t.Context(), "", "-c", script)
	if err != nil {
		t.Fatal(err)
	}
	if len(stdout) > runtimeOutputCap || len(stderr) > runtimeOutputCap {
		t.Errorf("kept %d and %d bytes, want at most %d each", len(stdout), len(stderr), runtimeOutputCap)
	}
	if !strings.HasSuffix(string(stdout), "END") || !strings.HasPrefix(string(stderr), "err") {
		t.Errorf("want the tail of stdout and the stderr stream, got %q and %q", tailString(string(stdout), 8), tailString(string(stderr), 8))
	}
}

func TestMaintainerScanImageFallbacks(t *testing.T) {
	const fallback = "oss-scanner: verify runs in the runner image: "
	run := func(d ContainerRunner, sj SkillJob) (string, string) {
		w := &Worker{Runner: d, DockerfileBuilder: newFakeAgentBuilder(&fakeRuntime{})}
		var logged []string
		got, release := w.maintainerScanImage(t.Context(), 9, sj, "scrutineer-oss-build:m", func(e Event) { logged = append(logged, e.Text) })
		release()
		return got, strings.Join(logged, "\n")
	}
	base := ContainerRunner{Image: "runner:1"}
	w := &Worker{Runner: base, DockerfileBuilder: newFakeAgentBuilder(&fakeRuntime{curlErr: errors.New("exit status 1")})}
	var logged []string
	got, release := w.maintainerScanImage(t.Context(), 9, SkillJob{Name: verifySkillName}, "scrutineer-oss-build:m", func(e Event) { logged = append(logged, e.Text) })
	release()
	if want := fallback + "the maintainer image has no curl, which verify needs to fetch the finding from the skill API"; got != "" || !strings.Contains(strings.Join(logged, "\n"), want) {
		t.Errorf("no curl: image = %q, log = %q, want %q", got, logged, want)
	}
	for _, profile := range []string{"python", "default"} {
		got, log := run(base, SkillJob{Name: verifySkillName, Profile: profile})
		if got != "" || !strings.Contains(log, fallback+"the scan pins a runner profile") {
			t.Errorf("profile %q: image = %q, log = %q", profile, got, log)
		}
	}
	oc := base
	oc.Harness = OpencodeHarness{}
	if got, log := run(oc, SkillJob{Name: verifySkillName, Model: "anthropic/claude-x"}); got == "" || strings.Contains(log, fallback) {
		t.Errorf("a stock provider: image = %q, log = %q", got, log)
	}
	for name, cfg := range map[string]OpencodeProviderConfig{
		"own image":    {RunnerImage: "provider:1"},
		"binaries":     {RequiredBinaries: []string{"aws"}},
		"unresolvable": {APIKeyEnv: "SCRUTINEER_TEST_UNSET_PROVIDER_KEY"},
	} {
		d := oc
		d.OpencodeProviders = map[string]OpencodeProviderConfig{"groq": cfg}
		if got, log := run(d, SkillJob{Name: verifySkillName, Model: "groq/m"}); got != "" || !strings.Contains(log, fallback+"the OpenCode provider") {
			t.Errorf("%s: image = %q, log = %q", name, got, log)
		}
	}
	if got, log := run(oc, SkillJob{Name: verifySkillName, Model: "nope/m"}); got != "" || !strings.Contains(log, fallback+"the OpenCode provider") {
		t.Errorf("an unknown provider: image = %q, log = %q", got, log)
	}
}

// TestPruneSkipsTruncatedListing removes nothing when image ls hits the output
// cap, since the missing rows could name a held or foreign-tagged image.
func TestPruneSkipsTruncatedListing(t *testing.T) {
	f := &fakeRuntime{}
	b := pruneBuilder(f)
	f.imageLs = pruneListing + strings.Repeat("x", runtimeOutputCap)
	b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
	for _, c := range f.calls {
		if c[1] == "rm" {
			t.Fatalf("removed %v from a truncated listing", c)
		}
	}
}

// TestPruneTargetsKeepsForeignTaggedImages removes an obsolete agent tag but
// not the image when that image also carries a tag outside the repository.
func TestPruneTargetsKeepsForeignTaggedImages(t *testing.T) {
	out := []byte(strings.Join([]string{
		"sha256:new\tscrutineer-oss-agent:new",
		"sha256:old\tscrutineer-oss-agent:old",
		"sha256:old\tbackup/agent:keep",
		"sha256:gone\t<none>:<none>",
	}, "\n"))
	tags, ids := pruneTargets(out, "sha256:new", "scrutineer-oss-agent:new", nil)
	if !slices.Equal(tags, []string{"scrutineer-oss-agent:old"}) {
		t.Errorf("tags = %v, want the obsolete agent tag", tags)
	}
	if !slices.Equal(ids, []string{"sha256:gone"}) {
		t.Errorf("ids = %v, want only the untagged image, not the foreign-tagged one", ids)
	}
}

// A scan that runs in the built image is told so in context.json, with the
// image's WORKDIR. A fallback leaves the file as it was.
func TestRecordBuiltImage(t *testing.T) {
	read := func(t *testing.T, workRoot string) skillContext {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(workRoot, "context.json"))
		if err != nil {
			t.Fatal(err)
		}
		var got skillContext
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	setup := func(t *testing.T, f *fakeRuntime) (*Worker, string, string, *skillContext) {
		t.Helper()
		workRoot := t.TempDir()
		skillDir := filepath.Join(workRoot, ".claude", "skills", verifySkillName)
		doc := skillContext{}
		doc.Scrutineer.OSSScanner = &skillContextOSSScanner{DockerfileFile: "oss_scanner/Dockerfile"}
		if err := writeSkillContext(workRoot, skillDir, doc); err != nil {
			t.Fatal(err)
		}
		w := &Worker{Runner: ContainerRunner{Image: "runner:1"}, DockerfileBuilder: newFakeAgentBuilder(f)}
		return w, workRoot, skillDir, &doc
	}
	t.Run("built image", func(t *testing.T) {
		f := &fakeRuntime{workdir: "/app"}
		w, workRoot, skillDir, doc := setup(t, f)
		image, release := w.maintainerScanImage(t.Context(), 9, SkillJob{Name: verifySkillName}, "scrutineer-oss-build:m", noEmit)
		defer release()
		if image == "" {
			t.Fatal("no agent image")
		}
		w.recordBuiltImage(t.Context(), workRoot, skillDir, doc, image, noEmit)
		got := read(t, workRoot).Scrutineer.OSSScanner
		if got == nil || !got.BuiltImage || got.ImageWorkdir != "/app" || got.DockerfileFile != "oss_scanner/Dockerfile" {
			t.Errorf("oss_scanner = %+v, want built_image, image_workdir /app and the staged Dockerfile kept", got)
		}
	})
	t.Run("no WORKDIR", func(t *testing.T) {
		w, workRoot, skillDir, doc := setup(t, &fakeRuntime{})
		w.recordBuiltImage(t.Context(), workRoot, skillDir, doc, "scrutineer-oss-agent:k", noEmit)
		if got := read(t, workRoot).Scrutineer.OSSScanner; !got.BuiltImage || got.ImageWorkdir != "" {
			t.Errorf("oss_scanner = %+v, want built_image and no image_workdir", got)
		}
	})
	t.Run("fallback", func(t *testing.T) {
		f := &fakeRuntime{workdir: "/app", curlErr: errors.New("exit status 1")}
		w, workRoot, skillDir, doc := setup(t, f)
		before, err := os.ReadFile(filepath.Join(workRoot, "context.json"))
		if err != nil {
			t.Fatal(err)
		}
		image, release := w.maintainerScanImage(t.Context(), 9, SkillJob{Name: verifySkillName}, "scrutineer-oss-build:m", noEmit)
		defer release()
		w.recordBuiltImage(t.Context(), workRoot, skillDir, doc, image, noEmit)
		after, err := os.ReadFile(filepath.Join(workRoot, "context.json"))
		if err != nil {
			t.Fatal(err)
		}
		if image != "" || !bytes.Equal(before, after) || doc.Scrutineer.OSSScanner.BuiltImage {
			t.Errorf("image = %q, context.json changed = %v", image, !bytes.Equal(before, after))
		}
	})
}

// TestPruneBlocksNewHoldsUntilRemovalEnds keeps a scan from taking a hold on a
// tag between the prune's held-tag snapshot and its last removal.
func TestPruneBlocksNewHoldsUntilRemovalEnds(t *testing.T) {
	f := &fakeRuntime{}
	b := pruneBuilder(f)
	base := b.runCmd
	inRemove, unblock := make(chan struct{}), make(chan struct{})
	var once sync.Once
	b.runCmd = func(ctx context.Context, stdin string, args ...string) ([]byte, []byte, error) {
		if len(args) > 1 && args[1] == "rm" {
			once.Do(func() {
				close(inRemove)
				<-unblock
			})
		}
		return base(ctx, stdin, args...)
	}
	pruned := make(chan struct{})
	go func() {
		b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
		close(pruned)
	}()
	<-inRemove

	held := make(chan func())
	go func() { held <- b.holdAgentImage("scrutineer-oss-agent:old") }()
	select {
	case release := <-held:
		release()
		t.Fatal("a hold was taken while the prune was still removing images")
	case <-time.After(100 * time.Millisecond):
	}
	close(unblock)
	<-pruned
	(<-held)()
}

// TestPruneStopsAtItsDeadline keeps a stalled removal from holding agentMu past
// one prune deadline: later removals are skipped and new holds go through.
func TestPruneStopsAtItsDeadline(t *testing.T) {
	orig := dockerfilePruneTimeout
	dockerfilePruneTimeout = time.Second
	t.Cleanup(func() { dockerfilePruneTimeout = orig })

	f := &fakeRuntime{}
	b := pruneBuilder(f)
	base := b.runCmd
	var removals int
	b.runCmd = func(ctx context.Context, stdin string, args ...string) ([]byte, []byte, error) {
		if len(args) > 1 && args[1] == "rm" {
			removals++
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}
		return base(ctx, stdin, args...)
	}
	start := time.Now()
	b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("prune took %s, want it bounded by its deadline", took)
	}
	if removals != 1 {
		t.Errorf("removals = %d, want the prune to stop after the stalled one", removals)
	}
	b.holdAgentImage("scrutineer-oss-agent:old")()
}

// TestPruneGivesUpWaitingForAgentLock keeps a prune queued behind another
// holder of agentMu within its own deadline: it returns without removing.
func TestPruneGivesUpWaitingForAgentLock(t *testing.T) {
	orig := dockerfilePruneTimeout
	dockerfilePruneTimeout = 200 * time.Millisecond
	t.Cleanup(func() { dockerfilePruneTimeout = orig })

	f := &fakeRuntime{}
	b := pruneBuilder(f)
	b.agentMu.Lock()
	defer b.agentMu.Unlock()
	start := time.Now()
	b.pruneOlderImages(dockerfileAgentRepoLabel, 9, "scrutineer-oss-agent:new")
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("prune waited %s behind agentMu, want it bounded by its deadline", took)
	}
	for _, c := range f.calls {
		if c[1] == "rm" {
			t.Fatalf("removed %v without holding agentMu", c)
		}
	}
}
