package worker

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"scrutineer/internal/db"
)

func TestParseToolVersions(t *testing.T) {
	out := "zizmor=zizmor 1.26.1\n" +
		"semgrep=1.167.0\n" +
		"bandit=bandit 1.9.4\n" +
		"betterleaks=betterleaks version v1.8.1\n" +
		"harness=2.1.123 (Claude Code)\n"
	got := parseToolVersions(out)
	if got.Zizmor != "1.26.1" {
		t.Errorf("Zizmor = %q, want 1.26.1", got.Zizmor)
	}
	if got.Semgrep != "1.167.0" {
		t.Errorf("Semgrep = %q, want 1.167.0", got.Semgrep)
	}
	if got.Bandit != "1.9.4" {
		t.Errorf("Bandit = %q, want 1.9.4", got.Bandit)
	}
	if got.Betterleaks != "1.8.1" {
		t.Errorf("Betterleaks = %q, want 1.8.1", got.Betterleaks)
	}
	if got.Harness != "2.1.123" {
		t.Errorf("Harness = %q, want 2.1.123", got.Harness)
	}
}

func TestParseToolVersions_banditInterpreterLine(t *testing.T) {
	// `bandit --version` prints the interpreter it runs under on a second
	// line that carries an "=" of its own. queryToolsScript keeps only the
	// first line; this pins that the trailing line cannot displace a real
	// key even if it reaches the parser.
	got := parseToolVersions("bandit=bandit 1.9.4\n  python version = 3.12.9 (main)\nharness=2.1.123\n")
	if got.Bandit != "1.9.4" {
		t.Errorf("Bandit = %q, want 1.9.4", got.Bandit)
	}
	if got.Harness != "2.1.123" {
		t.Errorf("Harness = %q, want 2.1.123", got.Harness)
	}
}

func TestQueryToolsScript_usesHarnessBinary(t *testing.T) {
	// The active backend's binary is interpolated so adding a harness
	// requires no edit here.
	s := queryToolsScript("codex")
	if !strings.Contains(s, "$(codex --version") {
		t.Errorf("script = %q, want codex --version", s)
	}
	if strings.Contains(s, "claude") {
		t.Errorf("script = %q; must not hardcode a harness name", s)
	}
}

func TestParseToolVersions_missingTools(t *testing.T) {
	// A tool that is absent prints an empty value after the "=".
	got := parseToolVersions("zizmor=\nsemgrep=\nbandit=\nbetterleaks=\nharness=\n")
	if got != (RunnerToolVersions{}) {
		t.Errorf("expected zero value for empty versions, got %+v", got)
	}
}

func TestRunnerImageName(t *testing.T) {
	if got := RunnerImageName(ContainerRunner{Image: "example/runner:1"}); got != "example/runner:1" {
		t.Errorf("RunnerImageName(custom) = %q, want example/runner:1", got)
	}
	if got := RunnerImageName(ContainerRunner{}); got != DefaultRunnerImage {
		t.Errorf("RunnerImageName(default) = %q, want %q", got, DefaultRunnerImage)
	}
	if got := RunnerImageName(LocalClaude{}); got != "" {
		t.Errorf("RunnerImageName(local) = %q, want empty", got)
	}
	if got := RunnerImageName(nil); got != "" {
		t.Errorf("RunnerImageName(nil) = %q, want empty", got)
	}
}

// TestVersionReBanner covers the Apple `container --version` banners
// RuntimeServerVersion feeds versionRe.
func TestVersionReBanner(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"container-apiserver version 1.0.0 (build: release)", "1.0.0"},
		{"container CLI version 1.2.3", "1.2.3"},
		{"1.2", "1.2"},
		{"container version (2.0.1)", "2.0.1"},
		// No numeric minor, so nothing in the banner reads as a version.
		{"container version 4", ""},
		{"container-apiserver", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := versionRe.FindString(tc.in); got != tc.want {
			t.Errorf("versionRe.FindString(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRuntimeServerVersion_Apple(t *testing.T) {
	fakeContainer(t)
	got := RuntimeServerVersion(context.Background(), ContainerRuntime{Bin: "apple"})
	if got != "Apple container 1.2.3" {
		t.Errorf("RuntimeServerVersion(apple) = %q, want Apple container 1.2.3", got)
	}
}

func TestQueryRunnerToolVersions_AppleSkipsMissingImage(t *testing.T) {
	logPath := fakeContainer(t)
	got := QueryRunnerToolVersions(context.Background(), ContainerRuntime{Bin: "apple"}, "missing:latest", "claude")
	if got != (RunnerToolVersions{}) {
		t.Errorf("QueryRunnerToolVersions(missing image) = %+v, want zero value", got)
	}
	log := readFakeContainerLog(t, logPath)
	if !strings.Contains(log, "image inspect missing:latest") {
		t.Fatalf("expected local image probe, log = %q", log)
	}
	if strings.Contains(log, "\nrun ") || strings.HasPrefix(log, "run ") {
		t.Fatalf("missing Apple image should not trigger container run, log = %q", log)
	}
}

func TestQueryRunnerToolVersions_AppleRunsLocalImageWithoutPullNever(t *testing.T) {
	logPath := fakeContainer(t)
	got := QueryRunnerToolVersions(context.Background(), ContainerRuntime{Bin: "apple"}, "present:latest", "claude")
	if got.Zizmor != "1.2.3" || got.Semgrep != "4.5.6" || got.Bandit != "0.1.2" || got.Betterleaks != "1.8.1" || got.Harness != "7.8.9" {
		t.Fatalf("QueryRunnerToolVersions(local image) = %+v", got)
	}
	log := readFakeContainerLog(t, logPath)
	if !strings.Contains(log, "run --progress none --rm") {
		t.Errorf("Apple run should suppress progress, log = %q", log)
	}
	if strings.Contains(log, "--pull never") {
		t.Errorf("Apple run must not use Docker/Podman pull policy, log = %q", log)
	}
}

func fakeContainer(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "container.log")
	appleBinary := runtimeBin(ContainerRuntime{Bin: "apple"})
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$SCRUTINEER_FAKE_CONTAINER_LOG"
if [ "$1" = "--version" ]; then
  echo "container CLI version 1.2.3 (build: release)"
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  [ "$3" = "present:latest" ]
  exit $?
fi
if [ "$1" = "run" ]; then
  echo "zizmor=zizmor 1.2.3"
  echo "semgrep=4.5.6"
  echo "bandit=bandit 0.1.2"
  echo "betterleaks=betterleaks version v1.8.1"
  echo "harness=some-cli 7.8.9 (build abc)"
  exit 0
fi
exit 64
`
	writeFakeBin(t, dir, appleBinary, script)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SCRUTINEER_FAKE_CONTAINER_LOG", logPath)
	return logPath
}

func readFakeContainerLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBackendVersionProbesImageOncePerDigest(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.log")
	t.Setenv("FAKE_RUNTIME_LOG", logPath)
	runtime := writeFakeBin(t, dir, "fake-runtime", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FAKE_RUNTIME_LOG\"\necho '2.1.335 (Claude Code)'\n")
	rt := ContainerRuntime{Bin: runtime}
	for range 2 {
		if got := backendVersion(t.Context(), rt, "runner:1", "sha256:probe-once", "claude"); got != "2.1.335" {
			t.Fatalf("backendVersion = %q, want 2.1.335", got)
		}
	}
	log := readFakeContainerLog(t, logPath)
	if strings.Count(log, "\n") != 1 || !strings.Contains(log, "--entrypoint claude -- runner:1 --version") {
		t.Errorf("runtime log = %q, want one --version run of runner:1", log)
	}
}

// A second scan on the same image waits for the probe in flight and reads its
// result instead of starting another container.
func TestBackendVersionProbesOneImageAtATime(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.log")
	release := filepath.Join(dir, "release")
	t.Setenv("FAKE_RUNTIME_LOG", logPath)
	t.Setenv("FAKE_RUNTIME_RELEASE", release)
	t.Cleanup(func() { _ = os.WriteFile(release, nil, 0o600) })
	runtime := writeFakeBin(t, dir, "fake-runtime", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FAKE_RUNTIME_LOG\"\nwhile [ ! -f \"$FAKE_RUNTIME_RELEASE\" ]; do sleep 0.01; done\necho '2.1.335 (Claude Code)'\n")
	rt := ContainerRuntime{Bin: runtime}
	probe := func() <-chan string {
		out := make(chan string, 1)
		go func() { out <- backendVersion(context.Background(), rt, "runner:1", "sha256:one-at-a-time", "claude") }()
		return out
	}
	probes := func() int {
		b, _ := os.ReadFile(logPath)
		return strings.Count(string(b), "\n")
	}

	first := probe()
	waitUntil(t, func() bool { return probes() == 1 })
	second := probe()
	waitUntil(t, func() bool { return probes() == 2 || blockedOnBackendProbeSlot() })
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, got := range []string{<-first, <-second} {
		if got != "2.1.335" {
			t.Errorf("backendVersion = %q, want 2.1.335", got)
		}
	}
	log := readFakeContainerLog(t, logPath)
	if strings.Count(log, "\n") != 1 || !strings.Contains(log, "--network none") {
		t.Errorf("runtime log = %q, want one probe with networking disabled", log)
	}
}

// blockedOnBackendProbeSlot reports whether a goroutine waits for the probe
// slot inside backendVersion.
func blockedOnBackendProbeSlot() bool {
	var b strings.Builder
	_ = pprof.Lookup("goroutine").WriteTo(&b, 2)
	for g := range strings.SplitSeq(b.String(), "\n\n") {
		if strings.Contains(g, " [select") && strings.Contains(g, "worker.backendVersion(") {
			return true
		}
	}
	return false
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
	}
}

func TestBackendVersionUnavailable(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.log")
	t.Setenv("FAKE_RUNTIME_LOG", logPath)
	failing := writeFakeBin(t, dir, "fake-runtime", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$FAKE_RUNTIME_LOG\"\nexit 1\n")
	rt := ContainerRuntime{Bin: failing}
	if got := backendVersion(t.Context(), rt, "runner:1", "", "claude"); got != "" {
		t.Errorf("backendVersion without digest = %q, want empty", got)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Errorf("an image without digest was probed, stat err = %v", err)
	}
	for range 2 {
		if got := backendVersion(t.Context(), rt, "runner:1", "sha256:probe-fails", "claude"); got != "" {
			t.Errorf("backendVersion of a failing probe = %q, want empty", got)
		}
	}
	log := readFakeContainerLog(t, logPath)
	if strings.Count(log, " --version\n") != 2 {
		t.Errorf("runtime log = %q, want a failed probe retried rather than cached", log)
	}
	names := regexp.MustCompile(`--name (\S+)`).FindAllStringSubmatch(log, -1)
	if len(names) != 2 {
		t.Fatalf("runtime log = %q, want two named probe containers", log)
	}
	for _, name := range names {
		if !strings.Contains(log, "rm --force "+name[1]+"\n") {
			t.Errorf("failed probe container %s was not force-removed, log = %q", name[1], log)
		}
	}
}

func TestBackendVersionStopsWaitingWhenCancelled(t *testing.T) {
	backendProbeSlot <- struct{}{}
	defer func() { <-backendProbeSlot }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := backendVersion(ctx, ContainerRuntime{Bin: "unused"}, "runner:1", "sha256:cancelled", "claude"); got != "" {
		t.Errorf("backendVersion while another probe runs = %q, want empty", got)
	}
}

func TestContainerRunSkillRecordsRunnerProvenanceWhenCloneFails(t *testing.T) {
	runtime := writeFakeRuntime(t, "#!/bin/sh\ncase \"$*\" in\n  'image inspect'*) echo 'runner@sha256:clone-fails' ;;\n  *) exit 1 ;;\nesac\n")
	d := ContainerRunner{Runtime: ContainerRuntime{Bin: runtime}, Image: "runner:1"}
	sj := SkillJob{Repo: db.Repository{URL: filepath.Join(t.TempDir(), "missing")}, WorkRoot: t.TempDir()}
	res, err := d.RunSkill(t.Context(), sj, func(Event) {})
	if err == nil {
		t.Fatal("clone of a missing repository succeeded")
	}
	if res.RunnerImage != "runner:1" || res.RunnerImageDigest != "sha256:clone-fails" {
		t.Errorf("result = %+v, want the runner provenance recorded before the clone", res)
	}
}

// The backend version comes from the profile image the scan runs, while the
// runner image columns keep describing its base.
func TestContainerRunSkillProbesProfileImageVersion(t *testing.T) {
	profiles := t.TempDir()
	if err := os.MkdirAll(filepath.Join(profiles, "ruby"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profiles, "ruby", "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
for image; do :; done
case "$*" in
  'image inspect --format'*) echo "$image@sha256:$image" ;;
  'image inspect'*) ;;
  buildx*) exit 1 ;;
  *scrutineer-profile-*--version) echo '2.0.0' ;;
  *--version) echo '1.0.0' ;;
esac
`
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "docker", script)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := ContainerRunner{Image: "runner:profile-probe", ProfilesDir: profiles, Harness: dockerNoopHarness{}}
	res, err := d.RunSkill(t.Context(), SkillJob{WorkRoot: work, SrcReady: true, Name: "noop", Profile: "ruby"}, func(Event) {})
	if err != nil {
		t.Fatal(err)
	}
	if res.Profile != "ruby" || res.BackendVersion != "2.0.0" || res.RunnerImageDigest != "sha256:runner:profile-probe" {
		t.Errorf("result = %+v, want the ruby profile's version beside the base image digest", res)
	}
}
