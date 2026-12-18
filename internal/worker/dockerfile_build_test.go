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

func TestOlderBuildImagesAndPrefixedNames(t *testing.T) {
	// image ls -a lists an image left untagged by a rebuild under the same
	// tag, so it is pruned by ID along with older tagged images.
	out := []byte("sha256:current\nsha256:untagged\nsha256:older\nsha256:untagged\n\n")
	if got := olderBuildImages(out, "sha256:current"); !slices.Equal(got, []string{"sha256:untagged", "sha256:older"}) {
		t.Errorf("olderBuildImages = %v", got)
	}
	names := []byte("scrutineer-build-1\nscrutineer-build-proxy-1\nmy-scrutineer-build-x\n")
	if got := buildResourceNames(names); !slices.Equal(got, []string{"scrutineer-build-1", "scrutineer-build-proxy-1"}) {
		t.Errorf("buildResourceNames = %v", got)
	}
}

// Only builds whose owner has exited are swept, so a second instance on the
// same daemon leaves a live build alone. A name with the sweeping process's
// own PID is residue from an earlier process that had that PID.
func TestOrphanBuildResources(t *testing.T) {
	live := strconv.Itoa(os.Getppid())
	self := strconv.Itoa(os.Getpid())
	dead := "999999999"
	const id = "0123456789ab"
	names := []string{
		dockerfileBuildPrefix + live + "-" + id,
		dockerfileBuildKitPrefix + live + "-" + id,
		dockerfileBuildPrefix + dead + "-" + id,
		dockerfileBuildProxyPrefix + dead + "-" + id,
		dockerfileBuildKitPrefix + dead + "-" + id,
		dockerfileBuildPrefix + "notapid-" + id,
		dockerfileBuildPrefix + dead + "-short",
		dockerfileBuildProxyPrefix + self + "-" + id,
		dockerfileBuildPrefix + self + "-" + id,
	}
	want := []string{names[2], names[3], names[4], names[7], names[8]}
	if got := orphanBuildResources(names); !slices.Equal(got, want) {
		t.Fatalf("orphans = %v, want %v", got, want)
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
