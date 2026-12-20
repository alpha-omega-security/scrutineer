package worker

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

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
	for _, w := range append([]string{ca, "ENTRYPOINT []\n", "CMD []\n", "ENV PATH=$PATH:/usr/local/bin\n"}, want...) {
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
	args := agentProbeArgs(ContainerRuntime{Bin: "docker"}, "probe-1", "scrutineer-oss-agent:k", "claude")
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
	apple := agentProbeArgs(ContainerRuntime{Bin: runtimeApple}, "p", "i", "claude")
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
}

func (f *fakeRuntime) run(_ context.Context, stdin string, args ...string) (stdout, stderr []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, args)
	f.stdins = append(f.stdins, stdin)
	switch args[0] {
	case "image":
		if args[1] == "inspect" {
			ref := args[len(args)-1]
			if id, ok := f.ids[ref]; ok {
				return []byte(id + "\n"), nil, nil
			}
			return nil, []byte("no such image"), errors.New("exit status 1")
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

	tag, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, emit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tag, dockerfileAgentImageRepo+":") {
		t.Fatalf("tag = %q", tag)
	}
	if f.count("build") != 1 || f.count("run") != 1 {
		t.Fatalf("calls = %v, want one build and one probe", f.calls)
	}
	for i, c := range f.calls {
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

	again, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, emit)
	if err != nil || again != tag {
		t.Fatalf("second call = %q, %v; want %q", again, err, tag)
	}
	if f.count("build") != 1 || f.count("run") != 1 {
		t.Errorf("a cached agent image and probe were repeated: %v", f.calls)
	}

	other, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", CodexHarness{}, emit)
	if err != nil || other == tag {
		t.Fatalf("codex = %q, %v; want a separate image from %q", other, err, tag)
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
		{"missing maintainer image", func(f *fakeRuntime) { delete(f.ids, "scrutineer-oss-build:m") }, ClaudeHarness{}, "maintainer image scrutineer-oss-build:m", 0, 0},
		{"missing runner image", func(f *fakeRuntime) { delete(f.ids, "runner:1") }, ClaudeHarness{}, "runner image runner:1", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRuntime{}
			b := newFakeAgentBuilder(f)
			c.setup(f)
			tag, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", c.h, noEmit)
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
	_, _ = b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit)
	if f.count("rm") != 1 {
		t.Errorf("calls = %v, want the probe container removed", f.calls)
	}
	f.probeErr = nil
	if _, err := b.AgentImage(t.Context(), 9, "scrutineer-oss-build:m", ClaudeHarness{}, noEmit); err != nil {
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
	tags, ids := pruneTargets(out, "sha256:build", "scrutineer-oss-build:keep")
	if !slices.Equal(tags, []string{"scrutineer-oss-build:old"}) || !slices.Equal(ids, []string{"sha256:old"}) {
		t.Errorf("tags = %v, ids = %v; the agent image must be left to its own prune", tags, ids)
	}
	tags, ids = pruneTargets(out, "sha256:agent", "scrutineer-oss-agent:k")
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
		got := w.maintainerScanImage(t.Context(), 9, sj, "scrutineer-oss-build:m", func(e Event) { logged = append(logged, e.Text) })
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
		if got != "" || !strings.Contains(log, fallback) {
			t.Fatalf("image = %q, log = %q", got, log)
		}
	})
	t.Run("verify runs on the host", func(t *testing.T) {
		split := HostSplitRunner{Container: container, Host: fakeRunner{}, HostSkills: []string{verifySkillName}}
		if got, _ := run(t, &fakeRuntime{}, split, verify); got != "" {
			t.Fatalf("image = %q for a host skill", got)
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
