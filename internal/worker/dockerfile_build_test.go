package worker

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alpha-omega-security/harness/container"

	"scrutineer/internal/db"
)

func TestDockerfileBuilderSupportError(t *testing.T) {
	for _, tc := range []struct {
		name string
		rt   ContainerRuntime
		ok   bool
	}{
		{"docker 28", ContainerRuntime{Bin: "docker", Version: "28.0.1"}, true},
		{"docker 29 default bin", ContainerRuntime{Version: "29.4.2"}, true},
		{"docker 27", ContainerRuntime{Bin: "docker", Version: "27.5.1"}, false},
		{"docker unknown version", ContainerRuntime{Bin: "docker"}, false},
		{"podman", ContainerRuntime{Bin: runtimePodman, Version: "6.2.0"}, false},
		{"apple", ContainerRuntime{Bin: runtimeApple, Version: "0.7.1"}, false},
	} {
		b := &DockerfileBuilder{Runtime: tc.rt}
		if err := b.SupportError(); (err == nil) != tc.ok {
			t.Errorf("%s: SupportError() = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestDockerfileBuildKey(t *testing.T) {
	scan := &db.Scan{SubPath: "lib", Repository: db.Repository{ScanConfig: "skip:\n  - vendor/**\n"}}
	skill := &db.Skill{Paths: "**"}
	scope := ossScannerBuildScope(scan, skill, true)
	key := func(dockerfile, commit, scope, runner, buildkit string) string {
		return dockerfileBuildKey([]byte(dockerfile), commit, scope, runner, buildkit)
	}
	base := key("FROM alpine\n", "abc", scope, "sha256:runner", BuildKitImage)
	if base != key("FROM alpine\n", "abc", scope, "sha256:runner", BuildKitImage) {
		t.Fatal("key is not stable")
	}
	otherSkips := &db.Scan{SubPath: "lib", Repository: db.Repository{ScanConfig: "skip:\n  - docs/**\n"}}
	otherSubPath := &db.Scan{SubPath: "cmd", Repository: scan.Repository}
	for name, other := range map[string]string{
		"dockerfile":   key("FROM debian\n", "abc", scope, "sha256:runner", BuildKitImage),
		"commit":       key("FROM alpine\n", "abd", scope, "sha256:runner", BuildKitImage),
		"skip config":  key("FROM alpine\n", "abc", ossScannerBuildScope(otherSkips, skill, true), "sha256:runner", BuildKitImage),
		"sub_path":     key("FROM alpine\n", "abc", ossScannerBuildScope(otherSubPath, skill, true), "sha256:runner", BuildKitImage),
		"paths":        key("FROM alpine\n", "abc", ossScannerBuildScope(scan, &db.Skill{Paths: "src/**"}, true), "sha256:runner", BuildKitImage),
		"ignore_paths": key("FROM alpine\n", "abc", ossScannerBuildScope(scan, &db.Skill{Paths: "**", IgnorePaths: "vendor/**"}, true), "sha256:runner", BuildKitImage),
		"soft scope":   key("FROM alpine\n", "abc", ossScannerBuildScope(scan, skill, false), "sha256:runner", BuildKitImage),
		"runner":       key("FROM alpine\n", "abc", scope, "sha256:other", BuildKitImage),
		"buildkit":     key("FROM alpine\n", "abc", scope, "sha256:runner", "moby/buildkit:other"),
		// Length prefixes keep a byte moving between parts from colliding.
		"boundary": key("FROM alpine\na", "bc", scope, "sha256:runner", BuildKitImage),
	} {
		if other == base {
			t.Errorf("changing the %s did not change the key", name)
		}
	}
}

// A soft-scoped scan keeps the whole tree, so its sub_path does not split the cache.
func TestOSSScannerBuildScopeIgnoresSoftSubPath(t *testing.T) {
	skill := &db.Skill{}
	a := ossScannerBuildScope(&db.Scan{SubPath: "lib"}, skill, false)
	b := ossScannerBuildScope(&db.Scan{SubPath: "cmd"}, skill, false)
	if a != b {
		t.Fatalf("soft scope split the key: %q vs %q", a, b)
	}
}

func TestOSSScannerBuildRequest(t *testing.T) {
	work := t.TempDir()
	writeOSSFile(t, work, "oss_scanner/Dockerfile", "FROM alpine\n")
	remote := &db.Scan{RepositoryID: 7, Commit: "abc", Repository: db.Repository{URL: ossRepoURL}}
	req, err := ossScannerBuildRequest(work, "oss_scanner/Dockerfile", remote, &db.Skill{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if req.Rebuild || req.RepositoryID != 7 || req.Commit != "abc" || string(req.Dockerfile) != "FROM alpine\n" ||
		req.ContextDir != filepath.Join(work, "src") || req.DockerfileDir != filepath.Join(work, "oss_scanner") {
		t.Fatalf("remote request = %+v", req)
	}
	local := &db.Scan{Repository: db.Repository{URL: "file:///tmp/project"}}
	if req, err = ossScannerBuildRequest(work, "oss_scanner/Dockerfile", local, &db.Skill{}, false); err != nil || !req.Rebuild {
		t.Fatalf("local request = %+v, %v; want a rebuild on every scan", req, err)
	}
}

func TestAbsBuildDirsResolvesRelativeMounts(t *testing.T) {
	req, err := absBuildDirs(DockerfileBuildRequest{ContextDir: "data/work/scan-1/src", DockerfileDir: "data/work/scan-1/oss_scanner"})
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(req.ContextDir) || !filepath.IsAbs(req.DockerfileDir) ||
		!strings.HasSuffix(filepath.ToSlash(req.ContextDir), "data/work/scan-1/src") {
		t.Fatalf("dirs = %q, %q; want absolute", req.ContextDir, req.DockerfileDir)
	}
	args := strings.Join(buildKitRunArgs("k", "n", req, false), " ")
	if !strings.Contains(args, "-v "+req.ContextDir+":/context:ro") {
		t.Fatalf("BuildKit args do not mount the absolute context: %s", args)
	}
}

func TestOSSScannerBuildBudget(t *testing.T) {
	if _, cancel, ok := ossScannerBuildBudget(t.Context()); !ok {
		t.Fatal("no scan deadline refused the build")
	} else {
		cancel()
	}
	long, cancelLong := context.WithTimeout(t.Context(), time.Hour)
	defer cancelLong()
	ctx, cancel, ok := ossScannerBuildBudget(long)
	if !ok {
		t.Fatal("an hour left refused the build")
	}
	defer cancel()
	if deadline, _ := ctx.Deadline(); time.Until(deadline) > 31*time.Minute {
		t.Fatalf("build budget %s, want at most half the scan time", time.Until(deadline))
	}
	short, cancelShort := context.WithTimeout(t.Context(), 9*time.Minute)
	defer cancelShort()
	if _, _, ok := ossScannerBuildBudget(short); ok {
		t.Fatal("nine minutes left still started a build")
	}
}

func TestLockRepositoryWaitIsCancellable(t *testing.T) {
	b := &DockerfileBuilder{}
	unlock, err := b.lockRepository(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := b.lockRepository(cancelled, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting on a held slot = %v, want context.Canceled", err)
	}
	other, err := b.lockRepository(t.Context(), 2)
	if err != nil {
		t.Fatalf("another repository waited on the first: %v", err)
	}
	other()
	unlock()
	again, err := b.lockRepository(t.Context(), 1)
	if err != nil {
		t.Fatalf("slot not released: %v", err)
	}
	again()
}

func TestBuildKitImagePinnedByDigest(t *testing.T) {
	if !strings.HasPrefix(BuildKitImage, "moby/buildkit:") || !strings.Contains(BuildKitImage, "-rootless@sha256:") {
		t.Fatalf("BuildKitImage = %q, want a rootless tag pinned by digest", BuildKitImage)
	}
}

func TestBuildNetworkCreateArgsIsolateTheHost(t *testing.T) {
	args := strings.Join(buildNetworkCreateArgs("scrutineer-build-1"), " ")
	for _, want := range []string{
		"network create --internal",
		"--label " + ownerNSLabel(),
		"--ipv6=false",
		"com.docker.network.bridge.gateway_mode_ipv4=isolated",
		"com.docker.network.bridge.gateway_mode_ipv6=isolated",
		"-- scrutineer-build-1",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("network create args %q missing %q", args, want)
		}
	}
}

func TestBuildProxyRunArgs(t *testing.T) {
	cfg := container.SidecarConfig{
		Token:  "secret-token",
		Public: true,
		Deny:   []netip.Prefix{netip.MustParsePrefix("203.0.113.7/32")},
	}
	args := buildProxyRunArgs("runner:img", "scrutineer-build-proxy-1", "scrutineer-build-1", cfg)
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "secret-token") {
		t.Fatalf("token leaked into argv: %s", joined)
	}
	for _, want := range []string{
		"--network scrutineer-build-1",
		"--label " + ownerNSLabel(),
		"--cap-drop ALL",
		"--security-opt no-new-privileges",
		"--read-only",
		"-e " + container.ProxyTokenEnv + " ",
		"-e " + container.ProxyPublicEnv + "=true",
		"-e " + container.ProxyDenyEnv + "=203.0.113.7/32",
		"-e " + container.ProxyAPIPortEnv + "= ",
		"-- runner:img harness-proxy --require-capability=",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("proxy args missing %q: %s", want, joined)
		}
	}
}

func TestBuildKitRunArgs(t *testing.T) {
	req := DockerfileBuildRequest{ContextDir: "/w/src", DockerfileDir: "/w/oss_scanner"}
	args := buildKitRunArgs("scrutineer-build-kit-1", "scrutineer-build-1", req, false)
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--network scrutineer-build-1",
		"--label " + ownerNSLabel(),
		"--security-opt seccomp=unconfined",
		"--security-opt apparmor=unconfined",
		"--security-opt systempaths=unconfined",
		"--cpus " + dockerfileBuildCPUs,
		"--memory " + dockerfileBuildMemory,
		"--memory-swap " + dockerfileBuildMemory,
		"--pids-limit " + dockerfileBuildPIDs,
		"--tmpfs " + buildKitStateDir + ":rw,exec,size=" + dockerfileBuildDisk,
		"-v /w/src:/context:ro",
		"-v /w/oss_scanner:/dockerfile:ro",
		"-- " + BuildKitImage + " -c ",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("BuildKit args missing %q: %s", want, joined)
		}
	}
	// The proxy URL carries the token, so it arrives through the environment.
	for _, banned := range []string{"--privileged", "--oci-worker-no-process-sandbox", "HTTP_PROXY=http", "harness:"} {
		if strings.Contains(joined, banned) {
			t.Errorf("BuildKit args contain %q: %s", banned, joined)
		}
	}
	if relabeled := strings.Join(buildKitRunArgs("k", "n", req, true), " "); !strings.Contains(relabeled, "/w/src:/context:ro,z") {
		t.Errorf("SELinux relabel missing: %s", relabeled)
	}
}

func TestBuildKitScriptPassesProxyAsBuildArgs(t *testing.T) {
	for _, want := range []string{
		`build-arg:HTTP_PROXY="$HTTP_PROXY"`,
		`build-arg:https_proxy="$HTTPS_PROXY"`,
		`--output type=docker,name="$BUILD_TAG"`,
		`label:"$BUILD_REPO_LABEL"`,
	} {
		if !strings.Contains(buildKitScript, want) {
			t.Errorf("buildKitScript missing %q", want)
		}
	}
}

func TestHostDenyPrefixes(t *testing.T) {
	b := &DockerfileBuilder{hostAddrs: func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("::ffff:198.51.100.9"), Mask: net.CIDRMask(24, 32)},
			&net.IPAddr{IP: net.ParseIP("192.0.2.1")},
		}, nil
	}}
	got, err := b.hostDenyPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("2001:db8::5/128"),
		netip.MustParsePrefix("198.51.100.9/32"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("deny = %v, want each interface address on its own", got)
	}
}

func TestPruneTargetsAndBuildResources(t *testing.T) {
	// image ls -a lists an image left untagged by a rebuild under the same tag.
	// An image two cache keys share carries both tags: the obsolete tag goes
	// first, since Docker refuses to remove an image by ID while several tags
	// reference it.
	out := []byte(strings.Join([]string{
		"sha256:current\tscrutineer-oss-build:keep",
		"sha256:current\tscrutineer-oss-build:samecontent",
		"sha256:untagged\t<none>:<none>",
		"sha256:shared\tscrutineer-oss-build:a",
		"sha256:shared\tscrutineer-oss-build:b",
		"",
	}, "\n"))
	tags, ids := pruneTargets(out, "sha256:current", "scrutineer-oss-build:keep", nil)
	if !slices.Equal(tags, []string{"scrutineer-oss-build:samecontent", "scrutineer-oss-build:a", "scrutineer-oss-build:b"}) {
		t.Errorf("tags = %v", tags)
	}
	if !slices.Equal(ids, []string{"sha256:untagged", "sha256:shared"}) {
		t.Errorf("ids = %v, want every image but the current one, once each", ids)
	}

	listed := []byte("scrutineer-build-1-0123456789ab\tpid:[1]\t2026-12-18 15:45:01 +0000 UTC\n" +
		"my-scrutineer-build-x\t\t2026-12-18 15:45:01 +0000 UTC\n" +
		"scrutineer-build-proxy-2-0123456789ab\t\t2026-12-18 15:45:01.123456789 +0000 UTC\n" +
		"scrutineer-build-kit-3-0123456789ab\t\t2026-12-18 19:15:01 +0330 +0330\n")
	got := parseBuildResources(listed)
	if len(got) != 3 || got[0].name != "scrutineer-build-1-0123456789ab" || got[0].ownerNS != "pid:[1]" ||
		got[0].created.IsZero() || got[1].created.IsZero() || got[1].ownerNS != "" {
		t.Errorf("parsed = %+v", got)
	}
	if len(got) == 3 && !got[2].created.Equal(got[0].created) {
		t.Errorf("created with an offset-named zone = %v, want %v", got[2].created, got[0].created)
	}
}

// In this process's PID namespace a build is residue once its owner has
// exited, or when it carries this process's own PID, since the sweep runs
// before any build of its own. From another namespace a PID proves nothing, so
// only a resource older than any build can run is removed.
func TestOrphanBuildResources(t *testing.T) {
	live := strconv.Itoa(os.Getppid())
	self := strconv.Itoa(os.Getpid())
	dead := "999999999"
	const id = "0123456789ab"
	ns, other := pidNamespace(), "pid:[other]"
	now := time.Now()
	young, old := now.Add(-time.Minute), now.Add(-dockerfileBuildMaxLifetime-time.Minute)
	resources := []buildResource{
		{name: dockerfileBuildPrefix + live + "-" + id, ownerNS: ns, created: young},
		{name: dockerfileBuildKitPrefix + live + "-" + id, ownerNS: ns, created: old},
		{name: dockerfileBuildPrefix + dead + "-" + id, ownerNS: ns, created: young},
		{name: dockerfileBuildProxyPrefix + self + "-" + id, ownerNS: ns, created: young},
		{name: dockerfileBuildPrefix + "notapid-" + id, ownerNS: ns, created: old},
		{name: dockerfileBuildPrefix + dead + "-short", ownerNS: ns, created: old},
		// Another namespace: a dead-looking or same PID is not evidence.
		{name: dockerfileBuildKitPrefix + dead + "-" + id, ownerNS: other, created: young},
		{name: dockerfileBuildProxyPrefix + self + "-" + id, ownerNS: other, created: young},
		{name: dockerfileBuildPrefix + live + "-" + id, ownerNS: other, created: old},
		{name: dockerfileBuildKitPrefix + self + "-" + id, ownerNS: other},
	}
	want := []string{resources[2].name, resources[3].name, resources[8].name}
	if got := orphanBuildResources(resources, now); !slices.Equal(got, want) {
		t.Fatalf("orphans = %v, want %v", got, want)
	}
	// An unknown namespace never matches, even another unknown one: two instances
	// that cannot read their namespace may both be PID 1, so a young resource
	// named with the sweep's own PID survives and only age removes it.
	unknown := []buildResource{
		{name: dockerfileBuildProxyPrefix + self + "-" + id, ownerNS: "", created: young},
		{name: dockerfileBuildPrefix + dead + "-" + id, ownerNS: "", created: young},
		{name: dockerfileBuildKitPrefix + self + "-" + id, ownerNS: "", created: old},
	}
	if got := orphansFor(unknown, now, os.Getpid(), ""); !slices.Equal(got, []string{unknown[2].name}) {
		t.Fatalf("orphans with an unknown namespace = %v, want only the expired one", got)
	}
	if got := orphansFor(unknown[:1], now, os.Getpid(), "pid:[1]"); len(got) != 0 {
		t.Fatalf("an unlabelled young resource was removed: %v", got)
	}

	// The periodic sweep goes by age alone, in any namespace and for this
	// process's own names, since no live build can be that old.
	if got := expiredBuildResources(resources, now); !slices.Equal(got, []string{resources[1].name, resources[8].name}) {
		t.Fatalf("expired = %v", got)
	}

	suffix, err := randomSuffix()
	if err != nil {
		t.Fatal(err)
	}
	if pid, ok := buildOwnerPID(dockerfileBuildKitPrefix + suffix); !ok || pid != os.Getpid() {
		t.Fatalf("owner of a fresh name = %d, %v", pid, ok)
	}
}

func TestTailBufferKeepsTheEnd(t *testing.T) {
	tb := &tailBuffer{limit: 5}
	_, _ = tb.Write([]byte("abc"))
	_, _ = tb.Write([]byte("defgh"))
	if tb.String() != "defgh" {
		t.Fatalf("tail = %q", tb.String())
	}
}

func TestEngineMajor(t *testing.T) {
	for in, want := range map[string]int{"28.0.1": 28, "v29.4.2": 29, "30": 30} {
		if got, ok := engineMajor(in); !ok || got != want {
			t.Errorf("engineMajor(%q) = %d, %v", in, got, ok)
		}
	}
	if _, ok := engineMajor("dev"); ok {
		t.Error("engineMajor(dev) ok")
	}
}

func TestStartExpiredSweepStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan struct{})
	go func() {
		(&DockerfileBuilder{}).StartExpiredSweep(ctx, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("StartExpiredSweep did not return after its context ended")
	}
}
