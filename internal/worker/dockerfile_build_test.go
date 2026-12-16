package worker

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/alpha-omega-security/harness/container"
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
	base := dockerfileBuildKey([]byte("FROM alpine\n"), "abc", "sha256:runner", BuildKitImage)
	if base != dockerfileBuildKey([]byte("FROM alpine\n"), "abc", "sha256:runner", BuildKitImage) {
		t.Fatal("key is not stable")
	}
	for name, other := range map[string]string{
		"dockerfile": dockerfileBuildKey([]byte("FROM debian\n"), "abc", "sha256:runner", BuildKitImage),
		"commit":     dockerfileBuildKey([]byte("FROM alpine\n"), "abd", "sha256:runner", BuildKitImage),
		"runner":     dockerfileBuildKey([]byte("FROM alpine\n"), "abc", "sha256:other", BuildKitImage),
		"buildkit":   dockerfileBuildKey([]byte("FROM alpine\n"), "abc", "sha256:runner", "moby/buildkit:other"),
		// Length prefixes keep a byte moving between parts from colliding.
		"boundary": dockerfileBuildKey([]byte("FROM alpine\na"), "bc", "sha256:runner", BuildKitImage),
	} {
		if other == base {
			t.Errorf("changing the %s did not change the key", name)
		}
	}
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
	out := []byte("scrutineer-oss-build:new\nscrutineer-oss-build:old\nother:old\n")
	if got := olderBuildImages(out, "scrutineer-oss-build:new"); !slices.Equal(got, []string{"scrutineer-oss-build:old"}) {
		t.Errorf("olderBuildImages = %v", got)
	}
	names := []byte("scrutineer-build-1\nscrutineer-build-proxy-1\nmy-scrutineer-build-x\n")
	if got := buildResourceNames(names); !slices.Equal(got, []string{"scrutineer-build-1", "scrutineer-build-proxy-1"}) {
		t.Errorf("buildResourceNames = %v", got)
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
