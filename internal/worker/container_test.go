package worker

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alpha-omega-security/harness"
)

// buildRunArgs is the no-provider shorthand tests use so they don't all repeat
// opencodeProvider{}/"/work". Production code calls buildRunArgsForProvider
// directly with the resolved provider.
func (d ContainerRunner) buildRunArgs(image string, hnet hardenedNet, harnessStateDir string) []string {
	return d.buildRunArgsForProvider("/work/abs", image, hnet, harnessStateDir, opencodeProvider{}, "/work")
}

func TestBuildRunArgs_ClaudeConfigMount(t *testing.T) {
	d := ContainerRunner{}

	with := d.buildRunArgs("img:latest", hardenedNet{}, "/data/harness-state/scan-7")
	if !hasAdjacent(with, "-v", "/data/harness-state/scan-7:/harness-state") {
		t.Errorf("expected the config dir bind mount in %v", with)
	}
	if !hasAdjacent(with, "-e", "CLAUDE_CONFIG_DIR=/harness-state") {
		t.Errorf("expected CLAUDE_CONFIG_DIR env in %v", with)
	}

	// No config dir → no mount and no env, so default scans are unchanged.
	without := d.buildRunArgs("img:latest", hardenedNet{}, "")
	for _, a := range without {
		if strings.Contains(a, "/harness-state") || strings.HasPrefix(a, "CLAUDE_CONFIG_DIR=") {
			t.Errorf("did not expect any harness-state args, got %q in %v", a, without)
		}
	}
}

func TestBuildRunArgs_CodexAccountAuthMount(t *testing.T) {
	h, err := HarnessByName("codex")
	if err != nil {
		t.Fatal(err)
	}
	d := ContainerRunner{
		Harness:          h,
		CodexAccountAuth: NewCodexAccountAuth("/secure/codex/auth.json"),
	}
	probe := strings.Join(d.buildContainerBaseArgs("/work/abs", hardenedNet{}, "/work"), " ")
	if strings.Contains(probe, "auth.json") || strings.Contains(probe, "/harness-state") || strings.Contains(probe, "CODEX_HOME") {
		t.Fatalf("capability probe received Codex credentials or state: %s", probe)
	}
	got := d.buildRunArgs("img:latest", hardenedNet{}, "/data/harness-state/scan-7")
	if !hasAdjacent(got, "-v", "/secure/codex/auth.json:/harness-state/auth.json") {
		t.Errorf("expected the shared Codex auth file mount in %v", got)
	}
	if !hasAdjacent(got, "-v", "/data/harness-state/scan-7:/harness-state") {
		t.Errorf("expected the private per-scan CODEX_HOME mount in %v", got)
	}
	if !hasAdjacent(got, "-e", "CODEX_HOME=/harness-state") {
		t.Errorf("expected CODEX_HOME env in %v", got)
	}
	withoutState := d.buildRunArgs("img:latest", hardenedNet{}, "")
	for _, arg := range withoutState {
		if strings.Contains(arg, "/secure/codex/auth.json") {
			t.Errorf("account credential mounted without a private Codex state directory: %v", withoutState)
		}
	}

	claude := ContainerRunner{CodexAccountAuth: NewCodexAccountAuth("/secure/codex/auth.json")}
	for _, arg := range claude.buildRunArgs("img:latest", hardenedNet{}, "/data/harness-state/scan-7") {
		if strings.Contains(arg, "/secure/codex/auth.json") {
			t.Errorf("Claude received the Codex account credential mount: %v", arg)
		}
	}
}

func TestRunSkill_CodexAccountAuthRequiresStateDir(t *testing.T) {
	h, err := HarnessByName("codex")
	if err != nil {
		t.Fatal(err)
	}
	d := ContainerRunner{
		Harness:          h,
		CodexAccountAuth: NewCodexAccountAuth("/secure/codex/auth.json"),
	}
	_, err = d.RunSkill(context.Background(), SkillJob{}, func(Event) {})
	if err == nil || !strings.Contains(err.Error(), "requires a per-job state directory") {
		t.Fatalf("RunSkill without a state directory error = %v", err)
	}
}

func TestBuildRunArgs_CodexAccountAuthSELinuxRelabel(t *testing.T) {
	h, err := HarnessByName("codex")
	if err != nil {
		t.Fatal(err)
	}
	d := ContainerRunner{
		Harness:          h,
		CodexAccountAuth: NewCodexAccountAuth("/secure/codex/auth.json"),
		SELinuxRelabel:   true,
	}
	got := d.buildRunArgs("img:latest", hardenedNet{}, "/data/harness-state/scan-7")
	if !hasAdjacent(got, "-v", "/secure/codex/auth.json:/harness-state/auth.json:z") {
		t.Errorf("expected relabeled Codex auth mount in %v", got)
	}
}

func TestBuildRunArgs_KeepIDGating(t *testing.T) {
	// --userns=keep-id is the rootless-podman bind-mount ownership fix. It must
	// appear ONLY for rootless podman; docker and rootful podman stay byte-for-
	// byte as before (no --userns token at all), so this also guards against a
	// regression that would silently alter the container arg vector.
	rootless := ContainerRunner{Runtime: ContainerRuntime{Bin: "podman", Rootless: true}}
	if got := rootless.buildRunArgs("img:latest", hardenedNet{}, ""); !slices.Contains(got, "--userns=keep-id") {
		t.Errorf("rootless podman: expected --userns=keep-id in %v", got)
	}

	for _, d := range []ContainerRunner{
		{}, // docker (zero value)
		{Runtime: ContainerRuntime{Bin: "docker"}},
		{Runtime: ContainerRuntime{Bin: "podman"}}, // rootful podman
	} {
		got := d.buildRunArgs("img:latest", hardenedNet{}, "")
		for _, a := range got {
			if strings.HasPrefix(a, "--userns") {
				t.Errorf("runtime %+v: unexpected %q in %v", d.Runtime, a, got)
			}
		}
	}

	// Rootless podman with a resume config dir keeps BOTH the mount and keep-id
	// so the persisted session store stays host-owned across container restarts.
	withCfg := rootless.buildRunArgs("img:latest", hardenedNet{}, "/data/cfg/scan-1")
	if !slices.Contains(withCfg, "--userns=keep-id") {
		t.Errorf("rootless+config: expected --userns=keep-id in %v", withCfg)
	}
	if !hasAdjacent(withCfg, "-v", "/data/cfg/scan-1:/harness-state") {
		t.Errorf("rootless+config: expected harness-state mount in %v", withCfg)
	}
}

func TestBuildRunArgs_AppleOmitsDockerOnlyFlags(t *testing.T) {
	d := ContainerRunner{
		Runtime:             ContainerRuntime{Bin: "apple"},
		HardenedRuntimeOnly: true,
	}
	got := d.buildRunArgs("img:latest", hardenedNet{}, "")
	for _, a := range got {
		if a == "--add-host" {
			t.Errorf("apple runtime must not receive Docker/Podman --add-host: %v", got)
		}
		if a == "--security-opt" {
			t.Errorf("apple runtime must not receive unsupported --security-opt: %v", got)
		}
	}
	if !slices.Contains(got, "--read-only") {
		t.Errorf("apple runtime should keep supported read-only rootfs flag: %v", got)
	}
	if !hasAdjacent(got, "--progress", "none") {
		t.Errorf("apple runtime should suppress runtime progress on stdout: %v", got)
	}
}

// TestBuildRunArgs_AppleHardenedProxyTargetsScanGateway covers the subtle part
// of Apple --hardened: with no --add-host to repoint host.docker.internal, the
// proxy env must name THIS scan's --internal gateway (not the default-network
// gateway the startup ProxyURL was built for), while still attaching the
// per-scan network, mounting rootfs read-only, and omitting the unsupported
// docker flags.
func TestBuildRunArgs_AppleHardenedProxyTargetsScanGateway(t *testing.T) {
	d := ContainerRunner{
		Runtime:  ContainerRuntime{Bin: "apple"},
		Hardened: true,
		ProxyURL: "http://scrutineer:tok@192.168.64.1:45000", // startup default-network gateway
	}
	hnet := hardenedNet{name: "scrutineer-hardened-9", gatewayIP: "192.168.128.1"}
	got := d.buildRunArgs("img:latest", hnet, "")
	joined := strings.Join(got, " ")

	if !strings.Contains(joined, "HTTPS_PROXY=http://scrutineer:tok@192.168.128.1:45000") {
		t.Errorf("apple hardened HTTPS_PROXY should target the per-scan gateway: %v", got)
	}
	if strings.Contains(joined, "192.168.64.1") {
		t.Errorf("apple hardened proxy must not keep the default-network gateway: %v", got)
	}
	if !hasAdjacent(got, "--network", "scrutineer-hardened-9") {
		t.Errorf("apple hardened should attach the per-scan --internal network: %v", got)
	}
	if !slices.Contains(got, "--read-only") {
		t.Errorf("apple hardened should mount rootfs read-only: %v", got)
	}
	for _, a := range got {
		if a == "--add-host" || a == "--security-opt" {
			t.Errorf("apple must not receive %q: %v", a, got)
		}
	}
}

func TestBuildRunArgs_SELinuxRelabel(t *testing.T) {
	// With relabeling on, every host bind mount must carry the ":z" shared
	// relabel so the container can access it on an SELinux host.
	on := ContainerRunner{SELinuxRelabel: true}
	got := on.buildRunArgs("img:latest", hardenedNet{}, "/data/cfg/scan-1")
	if !hasAdjacent(got, "-v", "/work/abs:/work:z") {
		t.Errorf("expected /work mount relabeled with :z in %v", got)
	}
	if !hasAdjacent(got, "-v", "/data/cfg/scan-1:/harness-state:z") {
		t.Errorf("expected /harness-state mount relabeled with :z in %v", got)
	}

	// With relabeling off (the zero value / default), mounts are byte-for-byte
	// unchanged -- no :z anywhere -- so non-SELinux hosts are unaffected.
	off := ContainerRunner{}
	got = off.buildRunArgs("img:latest", hardenedNet{}, "/data/cfg/scan-1")
	if !hasAdjacent(got, "-v", "/work/abs:/work") {
		t.Errorf("expected unrelabeled /work mount in %v", got)
	}
	if !hasAdjacent(got, "-v", "/data/cfg/scan-1:/harness-state") {
		t.Errorf("expected unrelabeled /harness-state mount in %v", got)
	}
	for _, a := range got {
		if strings.HasSuffix(a, ":z") || strings.HasSuffix(a, ",z") {
			t.Errorf("did not expect any :z relabel when SELinuxRelabel is false, got %q in %v", a, got)
		}
	}
}

// TestBuildRunArgs_ModelProxy exercises harnessEnvArgs's -model-proxy branch: a
// claude-like harness's own credential and base-url env must never reach the
// container. The proxy's base URL and a bare passthrough take their place, so
// containerProcessEnv (proved separately) is what fills that passthrough with
// the scan's token rather than the host's real key.
func TestBuildRunArgs_ModelProxy(t *testing.T) {
	h := stubHarness{env: []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_BASE_URL=https://original.example"}}
	proxyURL := "http://gw.internal:8080" + ModelProxyPathPrefix
	d := ContainerRunner{Harness: h, ModelProxy: &ModelProxy{}, ModelProxyURL: proxyURL}
	got := d.buildRunArgs("img:latest", hardenedNet{}, "")

	if !hasAdjacent(got, "-e", "ANTHROPIC_BASE_URL="+proxyURL) {
		t.Errorf("expected the model proxy base url in %v", got)
	}
	if !hasAdjacent(got, "-e", "ANTHROPIC_API_KEY") {
		t.Errorf("expected a bare ANTHROPIC_API_KEY passthrough in %v", got)
	}
	for _, leaked := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_BASE_URL=https://original.example"} {
		if hasAdjacent(got, "-e", leaked) {
			t.Errorf("model proxy mode leaked %q into %v", leaked, got)
		}
	}
}

// TestBuildRunArgs_WithoutModelProxyUnchanged pins today's args when
// ModelProxy is nil: -model-proxy must be strictly opt-in.
func TestBuildRunArgs_WithoutModelProxyUnchanged(t *testing.T) {
	h := stubHarness{env: []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}}
	got := ContainerRunner{Harness: h}.buildRunArgs("img:latest", hardenedNet{}, "")
	if !hasAdjacent(got, "-e", "ANTHROPIC_API_KEY") || !hasAdjacent(got, "-e", "CLAUDE_CODE_OAUTH_TOKEN") {
		t.Errorf("expected the harness env unchanged without a model proxy, got %v", got)
	}
}

func TestContainerProcessEnv(t *testing.T) {
	providerEnv := map[string]string{"FOO": "bar"}

	without := ContainerRunner{}
	if got := without.containerProcessEnv(providerEnv); !reflect.DeepEqual(got, providerEnv) {
		t.Errorf("no proxy: containerProcessEnv = %v, want the provider env unchanged", got)
	}

	withToken := ContainerRunner{ModelProxy: &ModelProxy{}, modelProxyToken: "scrutineer-scan-abc"}
	got := withToken.containerProcessEnv(providerEnv)
	if got["ANTHROPIC_API_KEY"] != "scrutineer-scan-abc" {
		t.Errorf("token not injected: %v", got)
	}
	if got["FOO"] != "bar" {
		t.Errorf("provider env dropped: %v", got)
	}
	if providerEnv["ANTHROPIC_API_KEY"] != "" {
		t.Error("containerProcessEnv mutated the caller's provider env map")
	}

	withoutToken := ContainerRunner{ModelProxy: &ModelProxy{}}
	got = withoutToken.containerProcessEnv(providerEnv)
	if v, ok := got["ANTHROPIC_API_KEY"]; !ok || v != "" {
		t.Errorf("an unissued token must still override to empty (fail closed), got %v", got)
	}
}

func TestIssueModelProxyToken(t *testing.T) {
	without := ContainerRunner{}
	got, revoke, err := without.issueModelProxyToken(context.Background())
	if err != nil || got.modelProxyToken != "" {
		t.Fatalf("no proxy: got %+v, err %v, want a no-op passthrough", got, err)
	}
	revoke() // must not panic

	mp, err := NewModelProxy("", "key", nil)
	if err != nil {
		t.Fatal(err)
	}
	noURL := ContainerRunner{ModelProxy: mp}
	if _, _, err := noURL.issueModelProxyToken(context.Background()); err == nil {
		t.Error("expected an error when ModelProxyURL is empty")
	}

	withURL := ContainerRunner{ModelProxy: mp, ModelProxyURL: "http://gw.internal:8080" + ModelProxyPathPrefix}
	issued, revoke, err := withURL.issueModelProxyToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if issued.modelProxyToken == "" {
		t.Fatal("expected a non-empty token")
	}
	revoke()
	req := httptest.NewRequest(http.MethodGet, ModelProxyPathPrefix+"/v1/models", nil)
	req.Header.Set("X-Api-Key", issued.modelProxyToken)
	w := httptest.NewRecorder()
	mp.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("revoked token status = %d, want 401", w.Code)
	}
}

// TestRunSkill_ModelProxyKeepsRealKeyOffRuntime proves the real
// ANTHROPIC_API_KEY never reaches the runtime process's env or argv: a fake
// runtime binary records both, standing in for what the docker/podman CLI
// would otherwise inherit and copy into the container via the bare
// "-e ANTHROPIC_API_KEY". It also proves the scan's token is revoked the
// moment RunSkill returns.
func TestRunSkill_ModelProxyKeepsRealKeyOffRuntime(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer upstream.Close()

	const realKey = "sk-ant-REAL-SECRET-should-never-leak"
	mp, err := NewModelProxy(upstream.URL, realKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyServer := httptest.NewServer(mp)
	defer proxyServer.Close()

	// The operator's real key is present in the host process environment,
	// exactly as it would be for any claude scan; model-proxy mode is what
	// must stop it flowing through to the runtime.
	t.Setenv("ANTHROPIC_API_KEY", realKey)

	recordDir := t.TempDir()
	t.Setenv("RECORD_DIR", recordDir)
	binDir := t.TempDir()
	script := "#!/bin/sh\nenv > \"$RECORD_DIR/env.txt\"\nprintf '%s\\n' \"$*\" > \"$RECORD_DIR/argv.txt\"\nexit 0\n"
	runtimePath := writeFakeBin(t, binDir, "runtime", script)

	d := ContainerRunner{
		Runtime:       ContainerRuntime{Bin: runtimePath},
		Harness:       dockerNoopHarness{stubHarness{env: []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"}}},
		ModelProxy:    mp,
		ModelProxyURL: proxyServer.URL + ModelProxyPathPrefix,
	}

	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := d.RunSkill(context.Background(), SkillJob{WorkRoot: work, SrcReady: true, Name: "noop"}, func(Event) {}); err != nil {
		t.Fatalf("RunSkill: %v", err)
	}

	envData, err := os.ReadFile(filepath.Join(recordDir, "env.txt"))
	if err != nil {
		t.Fatal(err)
	}
	argvData, err := os.ReadFile(filepath.Join(recordDir, "argv.txt"))
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(envData), realKey) {
		t.Errorf("real ANTHROPIC_API_KEY reached the runtime process env:\n%s", envData)
	}
	if strings.Contains(string(argvData), realKey) {
		t.Errorf("real ANTHROPIC_API_KEY reached the runtime argv:\n%s", argvData)
	}

	var issuedToken string
	for _, line := range strings.Split(string(envData), "\n") {
		if v, ok := strings.CutPrefix(line, "ANTHROPIC_API_KEY="); ok {
			issuedToken = v
		}
	}
	if !strings.HasPrefix(issuedToken, "scrutineer-scan-") {
		t.Fatalf("expected a scan token in ANTHROPIC_API_KEY, got %q", issuedToken)
	}

	req := httptest.NewRequest(http.MethodGet, ModelProxyPathPrefix+"/v1/models", nil)
	req.Header.Set("X-Api-Key", issuedToken)
	w := httptest.NewRecorder()
	mp.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("token still valid after RunSkill returned: status = %d", w.Code)
	}
}

// The scan container is named and force-removed once the run ends, whether the
// runtime CLI exits or is killed by cancellation.
func TestRunSkill_RemovesNamedScanContainer(t *testing.T) {
	for name, hold := range map[string]bool{"exited": false, "cancelled": true} {
		t.Run(name, func(t *testing.T) {
			recordDir := t.TempDir()
			t.Setenv("RECORD_DIR", recordDir)
			script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$RECORD_DIR/calls\"\n"
			if hold {
				script += "[ \"$1\" = run ] && exec sleep 30\n"
			}
			runtimePath := writeFakeBin(t, t.TempDir(), "runtime", script+"exit 0\n")
			d := ContainerRunner{Runtime: ContainerRuntime{Bin: runtimePath}, Harness: dockerNoopHarness{}}
			work := t.TempDir()
			if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			_, err := d.RunSkill(ctx, SkillJob{WorkRoot: work, SrcReady: true, Name: "noop"}, func(Event) {})
			if hold != (err != nil) {
				t.Fatalf("RunSkill error = %v", err)
			}

			calls, err := os.ReadFile(filepath.Join(recordDir, "calls"))
			if err != nil {
				t.Fatal(err)
			}
			container := runContainerName(string(calls))
			if !strings.HasPrefix(container, "scrutineer-scan-") {
				t.Fatalf("run call carried no scan container name:\n%s", calls)
			}
			if !strings.Contains(string(calls), "rm --force "+container+"\n") {
				t.Errorf("%s was not force-removed:\n%s", container, calls)
			}
		})
	}
}

// The scoped proxy port from a per-skill egress policy only reaches the Maven
// settings because prepareScanConfig runs after prepareExecution.
func TestRunSkill_MavenSettingsUseScopedPolicyProxy(t *testing.T) {
	recordDir := t.TempDir()
	t.Setenv("RECORD_DIR", recordDir)
	script := `#!/bin/sh
[ "$1" = run ] || exit 0
for arg in "$@"; do
	printf '%s\n' "$arg" >> "$RECORD_DIR/argv"
	case "$arg" in
	*:/scan-config:ro) cp "${arg%:/scan-config:ro}/maven/settings.xml" "$RECORD_DIR/settings.xml" ;;
	esac
done
exit 0
`
	runtimePath := writeFakeBin(t, t.TempDir(), "runtime", script)
	const stablePort = 41234
	d := ContainerRunner{
		Runtime:        ContainerRuntime{Bin: runtimePath, Version: "24.0.7"},
		Harness:        dockerNoopHarness{},
		Hardened:       true,
		EgressPolicies: map[string][]EgressGrant{"meta": {{Host: "a.example.com", Ports: []string{"443"}}}},
		ProviderProxy:  ScopedEgressProxyConfig{Allow: []string{"*.anthropic.com"}, APIPort: "8080", ContainerHost: "host.docker.internal"},
		ProxyURL:       ProxyURLForHost("stabletok", "host.docker.internal", stablePort),
		ScanConfigRoot: t.TempDir(),
	}
	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := d.RunSkill(ctx, SkillJob{WorkRoot: work, SrcReady: true, Name: "meta", ScanID: 1}, func(Event) {}); err != nil {
		t.Fatalf("RunSkill: %v", err)
	}
	settings, err := os.ReadFile(filepath.Join(recordDir, "settings.xml"))
	if err != nil {
		t.Fatalf("settings.xml was not captured: %v", err)
	}
	argv, err := os.ReadFile(filepath.Join(recordDir, "argv"))
	if err != nil {
		t.Fatal(err)
	}
	var proxy *url.URL
	for line := range strings.SplitSeq(string(argv), "\n") {
		if v, ok := strings.CutPrefix(line, "HTTPS_PROXY="); ok {
			if proxy, err = url.Parse(v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if proxy == nil {
		t.Fatalf("no HTTPS_PROXY in run args:\n%s", argv)
	}
	if proxy.Port() == strconv.Itoa(stablePort) {
		t.Fatalf("run used the stable proxy port %s, want the scoped one", proxy.Port())
	}
	if want := "<port>" + proxy.Port() + "</port>"; !strings.Contains(string(settings), want) {
		t.Errorf("settings missing %q: %s", want, settings)
	}
}

// runContainerName returns the --name of the last recorded run call.
func runContainerName(calls string) string {
	var name string
	for line := range strings.SplitSeq(calls, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "run" {
			continue
		}
		if i := slices.Index(fields, "--name"); i >= 0 && i+1 < len(fields) {
			name = fields[i+1]
		}
	}
	return name
}

func TestBuildRunArgs_ContainerHardening(t *testing.T) {
	user := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	const tmpfs = "/tmp:rw,noexec,nosuid,size=256m"
	const net = "scrutineer-hardened-9"

	hasNoNewPrivs := func(args []string) bool { return hasAdjacent(args, "--security-opt", "no-new-privileges") }

	// --hardened-runtime-only: read-only + no-new-privileges, but NOT the
	// per-scan --internal network -- that network is the part rootless podman
	// can't route to the host proxy, and is the whole reason this flag exists.
	roR := ContainerRunner{HardenedRuntimeOnly: true}.buildRunArgs("img:latest", hardenedNet{name: net}, "")
	if !slices.Contains(roR, "--read-only") || !hasNoNewPrivs(roR) {
		t.Errorf("hardened-rootless-runtime: expected --read-only + no-new-privileges in %v", roR)
	}
	if hasAdjacent(roR, "--network", net) {
		t.Errorf("hardened-rootless-runtime must NOT attach the per-scan --internal network: %v", roR)
	}

	// --hardened: the container hardening AND the per-scan network.
	h := ContainerRunner{Hardened: true}.buildRunArgs("img:latest", hardenedNet{name: net}, "")
	if !slices.Contains(h, "--read-only") || !hasNoNewPrivs(h) {
		t.Errorf("hardened: expected --read-only + no-new-privileges in %v", h)
	}
	if !hasAdjacent(h, "--network", net) {
		t.Errorf("hardened: expected the per-scan --internal network in %v", h)
	}
	// No-regression guard for --hardened: read-only, no-new-privileges, and the
	// per-scan network must stay one contiguous, correctly-ordered run. Splitting
	// the old single `if d.Hardened` block into two must not reorder or separate
	// them, so --hardened's arg vector is byte-for-byte what it was before.
	if i := slices.Index(h, "--read-only"); i < 0 || i+4 >= len(h) ||
		h[i+1] != "--security-opt" || h[i+2] != "no-new-privileges" ||
		h[i+3] != "--network" || h[i+4] != net {
		t.Errorf("hardened arg order changed (possible regression): %v", h)
	}

	// Default mode: neither container-hardening option (byte-for-byte unchanged).
	def := ContainerRunner{}.buildRunArgs("img:latest", hardenedNet{}, "")
	if slices.Contains(def, "--read-only") || hasNoNewPrivs(def) {
		t.Errorf("default mode must set neither --read-only nor no-new-privileges: %v", def)
	}

	// The baseline -- --cap-drop ALL, the /tmp tmpfs and, except on Windows,
	// the non-root --user -- is present in EVERY mode; the new flag must not
	// disturb that invariant.
	for _, mode := range []ContainerRunner{{}, {HardenedRuntimeOnly: true}, {Hardened: true}} {
		args := mode.buildRunArgs("img:latest", hardenedNet{name: net}, "")
		if !hasAdjacent(args, "--cap-drop", "ALL") {
			t.Errorf("%+v: missing --cap-drop ALL: %v", mode, args)
		}
		if runtime.GOOS == "windows" {
			if slices.Contains(args, "--user") {
				t.Errorf("%+v: --user has no host uid to map on windows: %v", mode, args)
			}
		} else if !hasAdjacent(args, "--user", user) {
			t.Errorf("%+v: missing --user %s: %v", mode, user, args)
		}
		if !hasAdjacent(args, "--tmpfs", tmpfs) {
			t.Errorf("%+v: missing --tmpfs: %v", mode, args)
		}
	}
}

func TestCheckHardenedWorkspace_GatedOnHardeningFlags(t *testing.T) {
	// A small real workspace is under the cap, so every mode passes.
	small := t.TempDir()
	for _, d := range []ContainerRunner{{}, {HardenedRuntimeOnly: true}, {Hardened: true}} {
		if err := d.checkHardenedWorkspace(small); err != nil {
			t.Errorf("%+v: small workspace should pass: %v", d, err)
		}
	}

	// The check must be ACTIVE under both hardening flags and a no-op otherwise.
	// dirSize errors on a missing path, so an active check surfaces that error
	// while a no-op returns nil -- a cheap way to assert the gating without
	// building a 2 GiB tree. This is the cap being folded into rootless hardening.
	missing := filepath.Join(t.TempDir(), "gone")
	if err := (ContainerRunner{}).checkHardenedWorkspace(missing); err != nil {
		t.Errorf("default mode must be a no-op, got %v", err)
	}
	if err := (ContainerRunner{HardenedRuntimeOnly: true}).checkHardenedWorkspace(missing); err == nil {
		t.Error("--hardened-runtime-only must run the workspace cap check")
	}
	if err := (ContainerRunner{Hardened: true}).checkHardenedWorkspace(missing); err == nil {
		t.Error("--hardened must run the workspace cap check")
	}
}

// hasAdjacent reports whether args contains flag immediately followed by val,
// matching how a container `run` takes `-v host:container` / `-e KEY=VAL` pairs.
func hasAdjacent(args []string, flag, val string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == val {
			return true
		}
	}
	return false
}

func TestDirSize_SumsRegularFilesAcrossSubdirs(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "nested", "deep")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a"), make([]byte, 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "b"), make([]byte, 512), 0o600); err != nil {
		t.Fatal(err)
	}

	n, err := dirSize(root)
	if err != nil {
		t.Fatalf("dirSize: %v", err)
	}
	if n != 1536 {
		t.Errorf("dirSize = %d, want 1536", n)
	}
}

func TestDirSize_ErrorsOnMissingRoot(t *testing.T) {
	// Walk on a missing path returns an error. The hardened cap relies
	// on this propagation to fail closed: an unverifiable workspace
	// must not slip past the size check.
	_, err := dirSize(filepath.Join(t.TempDir(), "does-not-exist"))
	if err == nil {
		t.Fatal("dirSize on missing path returned no error")
	}
}

func TestHardenedNetworkName_UniquePerScanID(t *testing.T) {
	tests := []struct {
		job  SkillJob
		want string
	}{
		{SkillJob{ScanID: 1}, "scrutineer-hardened-1"},
		{SkillJob{ScanID: 42}, "scrutineer-hardened-42"},
		{SkillJob{ScanID: 4294967295}, "scrutineer-hardened-4294967295"},
		// A job with no scan row keys on its own namespace, so a chat turn
		// never lands on the network of the scan whose id happens to match.
		{SkillJob{IsolationKey: "chat-42"}, "scrutineer-hardened-chat-42"},
	}
	for _, tc := range tests {
		if got := hardenedNetworkName(tc.job.isolationKey()); got != tc.want {
			t.Errorf("hardenedNetworkName(%+v) = %q, want %q", tc.job, got, tc.want)
		}
	}
	if !strings.HasPrefix(hardenedNetworkName(SkillJob{ScanID: 7}.isolationKey()), hardenedNetworkPrefix) {
		t.Errorf("hardenedNetworkName must start with %q to be sweepable", hardenedNetworkPrefix)
	}
}

func TestSetupHardenedNetwork_RefusesJobWithNoKey(t *testing.T) {
	// Neither key: refuse rather than collapse every such job onto network 0.
	// The guard runs before any runtime call, so this stays hermetic.
	d := ContainerRunner{Hardened: true}
	if _, _, err := d.setupHardenedNetwork(SkillJob{}, "img"); err == nil {
		t.Error("hardened run with no ScanID and no IsolationKey was accepted")
	}
	// A job carrying only IsolationKey (a chat turn) resolves to its own
	// network name rather than the shared "0"; the guard must let it through.
	if key := (SkillJob{IsolationKey: "chat-1"}).isolationKey(); key == "0" {
		t.Errorf("IsolationKey job resolved to the shared key %q", key)
	}
}

func TestParseHardenedNetworkNames_KeepsStrictPrefixOnly(t *testing.T) {
	// The runtime's --filter name= is a substring match, so output can include
	// false positives like a user-named "my-scrutineer-hardened-net". The
	// parser must keep only names that start with the strict prefix.
	in := []byte("\nscrutineer-hardened-1\nscrutineer-hardened-42\nmy-scrutineer-hardened-net\n  \nbridge\n")
	got := parseHardenedNetworkNames(in)
	want := []string{"scrutineer-hardened-1", "scrutineer-hardened-42"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseHardenedNetworkNames = %#v, want %#v", got, want)
	}
}

func TestParseHardenedNetworkNames_EmptyInput(t *testing.T) {
	if got := parseHardenedNetworkNames(nil); len(got) != 0 {
		t.Errorf("parseHardenedNetworkNames(nil) = %#v, want empty", got)
	}
	if got := parseHardenedNetworkNames([]byte("   \n\n")); len(got) != 0 {
		t.Errorf("parseHardenedNetworkNames(whitespace) = %#v, want empty", got)
	}
}

func TestNetworkListNamesArgs(t *testing.T) {
	// Apple's `network list` has neither --filter nor a Go-template --format, so
	// it lists every name with --quiet; docker/podman keep the filtered form.
	if got := networkListNamesArgs(ContainerRuntime{Bin: "apple"}); !slices.Equal(got, []string{"network", "list", "--quiet"}) {
		t.Errorf("apple networkListNamesArgs = %v", got)
	}
	for _, bin := range []string{"docker", "podman"} {
		got := networkListNamesArgs(ContainerRuntime{Bin: bin})
		if !hasAdjacent(got, "--filter", "name="+hardenedNetworkPrefix) || !hasAdjacent(got, "--format", "{{.Name}}") {
			t.Errorf("%s networkListNamesArgs = %v", bin, got)
		}
	}
}

func TestRouteGatewayIPv4_ParsesDefaultGateway(t *testing.T) {
	// The awk filter emits just the default route's gateway hex field, so that
	// single-field line is the only shape this needs to parse.
	if got := routeGatewayIPv4([]byte("0140A8C0\n")); got != "192.168.64.1" {
		t.Errorf("routeGatewayIPv4 = %q, want 192.168.64.1", got)
	}
	if got := routeGatewayIPv4([]byte("")); got != "" {
		t.Errorf("routeGatewayIPv4(empty) = %q, want empty", got)
	}
	if got := routeGatewayIPv4([]byte("nothex\n")); got != "" {
		t.Errorf("routeGatewayIPv4(non-hex) = %q, want empty", got)
	}
}

func TestRunSkill_HardenedRefusesZeroScanID(t *testing.T) {
	// The per-scan network name embeds ScanID. A zero ID collapses every
	// hardened scan onto scrutineer-hardened-0, which silently defeats
	// isolation -- the whole property this code path adds. Guard must
	// fire before any container invocation.
	work := t.TempDir()
	if err := os.MkdirAll(filepath.Join(work, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	d := ContainerRunner{Hardened: true}
	sj := SkillJob{
		WorkRoot: work,
		Name:     "noop",
		SrcReady: true,
		ScanID:   0,
	}
	_, err := d.RunSkill(context.Background(), sj, func(Event) {})
	if err == nil {
		t.Fatal("RunSkill with Hardened=true and ScanID=0 returned nil error")
	}
	if !strings.Contains(err.Error(), "ScanID") {
		t.Errorf("error %q does not mention ScanID", err)
	}
}

func TestDirSize_IgnoresIrregularEntries(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file"), make([]byte, 256), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(root, "link")); err != nil {
		// Symlink creation can fail on filesystems that don't support
		// it; skip rather than fail since the assertion below covers
		// the regular-file case either way.
		t.Skipf("symlink not supported: %v", err)
	}
	n, err := dirSize(root)
	if err != nil {
		t.Fatalf("dirSize: %v", err)
	}
	if n != 256 {
		t.Errorf("dirSize = %d, want 256 (symlinks must not be counted)", n)
	}
}

func TestHardenedProbeArgs(t *testing.T) {
	docker := ContainerRuntime{Bin: "docker"}
	apple := ContainerRuntime{Bin: "apple"}

	// The block probe is security-load-bearing: it must run on the per-scan
	// internal network, carry no proxy env (or it would test the proxy path
	// instead of raw egress), hit a literal IP (so a pass is not just blocked
	// DNS), and guard against a curl-less image.
	block := hardenedEgressBlockArgs(docker, "scrutineer-hardened-7", "img:latest")
	if !hasAdjacent(block, "--network", "scrutineer-hardened-7") {
		t.Errorf("block probe missing --network: %v", block)
	}
	if !hasAdjacent(block, "--cap-drop", "ALL") {
		t.Errorf("block probe missing --cap-drop ALL: %v", block)
	}
	for _, a := range block {
		if strings.Contains(a, "HTTPS_PROXY") || strings.Contains(a, "HTTP_PROXY") {
			t.Errorf("block probe must not set proxy env: %v", block)
		}
	}
	joined := strings.Join(block, " ")
	if !strings.Contains(joined, "1.1.1.1") {
		t.Errorf("block probe should hit a literal IP: %v", block)
	}
	if !strings.Contains(joined, "NOCURL") {
		t.Errorf("block probe should guard against missing curl: %v", block)
	}

	// docker/podman reach probe wires the gateway alias the same way the real
	// run does and targets the proxy port through that alias.
	reach := hardenedProxyReachArgs(docker, "scrutineer-hardened-7", "192.0.2.5", "54321", "img:latest")
	if !hasAdjacent(reach, "--network", "scrutineer-hardened-7") {
		t.Errorf("reach probe missing --network: %v", reach)
	}
	if !hasAdjacent(reach, "--add-host", HostGatewayAlias+":192.0.2.5") {
		t.Errorf("reach probe missing gateway add-host: %v", reach)
	}
	if !strings.Contains(strings.Join(reach, " "), HostGatewayAlias+":54321") {
		t.Errorf("reach probe should target the proxy port via the alias: %v", reach)
	}

	// Apple has no --add-host: the block probe still suppresses lifecycle
	// progress, and the reach probe targets the resolved gateway IP:port
	// directly (the same address buildRunArgs points the proxy env at).
	appleBlock := hardenedEgressBlockArgs(apple, "scrutineer-hardened-7", "img:latest")
	if !hasAdjacent(appleBlock, "--progress", "none") {
		t.Errorf("apple block probe should suppress progress: %v", appleBlock)
	}
	appleReach := hardenedProxyReachArgs(apple, "scrutineer-hardened-7", "192.168.128.1", "54321", "img:latest")
	for _, a := range appleReach {
		if a == "--add-host" {
			t.Errorf("apple reach probe must not use --add-host: %v", appleReach)
		}
	}
	if !hasAdjacent(appleReach, "--progress", "none") {
		t.Errorf("apple reach probe should suppress progress: %v", appleReach)
	}
	if !strings.Contains(strings.Join(appleReach, " "), "192.168.128.1:54321") {
		t.Errorf("apple reach probe should target the gateway IP:port directly: %v", appleReach)
	}
}

func TestProxyPortFromURL(t *testing.T) {
	if port, err := proxyPortFromURL("http://scrutineer:tok@host.docker.internal:54321"); err != nil || port != "54321" {
		t.Errorf("proxyPortFromURL = %q,%v; want 54321,nil", port, err)
	}
	if _, err := proxyPortFromURL("http://host.docker.internal"); err == nil {
		t.Error("expected error for URL without a port")
	}
	if _, err := proxyPortFromURL("://bad"); err == nil {
		t.Error("expected error for malformed URL")
	}
}

func TestRedactURLUserinfo(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"https://proxy.example.com/v1", "https://proxy.example.com/v1"},
		{"https://user:secret@proxy.example.com/v1", "https://REDACTED@proxy.example.com/v1"},
		{"https://onlyuser@proxy.example.com/v1", "https://REDACTED@proxy.example.com/v1"},
		{"not a url", "not a url"},
		{"", ""},
	}
	for _, c := range cases {
		got := redactURLUserinfo(c.in)
		if got != c.want {
			t.Errorf("redactURLUserinfo(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestResolveProfile_SubPath(t *testing.T) {
	// Detection runs against work/subPath, not work: stub detectProfile to
	// record the srcDir it was handed and assert the join happened.
	work := t.TempDir()
	var seenSrc string
	d := ContainerRunner{
		ProfilesDir: t.TempDir(), // present so resolveProfile doesn't short-circuit
		detectProfile: func(_ context.Context, _ ContainerRuntime, _, srcDir string, _ bool) Profile {
			seenSrc = srcDir
			return Profile{}
		},
	}
	emit := func(Event) {}

	d.resolveProfile(context.Background(), "", work, "", emit)
	if seenSrc != work {
		t.Errorf("no subPath: srcDir = %q, want %q", seenSrc, work)
	}

	d.resolveProfile(context.Background(), "", work, "nested/php-ext", emit)
	want := filepath.Join(work, "nested", "php-ext")
	if seenSrc != want {
		t.Errorf("with subPath: srcDir = %q, want %q", seenSrc, want)
	}

	// A requested profile bypasses detection entirely.
	seenSrc = ""
	d.resolveProfile(context.Background(), "php-ext", work, "nested", emit)
	if seenSrc != "" {
		t.Errorf("requested profile should not call detectProfile, but srcDir = %q", seenSrc)
	}
}

// TestResolveProfile_DegradesToFallback exercises the FallbackProfile degrade
// loop: when a profile's own image can't be built, the scan must continue under
// its fallback rather than the guide-less default runner. ruby-ext ships no
// Dockerfile here, so EnsureImage fails the read before it touches the runtime;
// ruby's Dockerfile is present, and a stub docker whose `image inspect` exits 0
// lets ruby resolve from cache with no real build. resolveProfile should log the
// fallback and hand back the ruby profile, not the default.
func TestResolveProfile_DegradesToFallback(t *testing.T) {
	// This drives ruby-ext -> ruby specifically; fail loudly if the registry
	// wiring the test depends on ever changes.
	if got := ProfileByName("ruby-ext").FallbackProfile; got != "ruby" {
		t.Fatalf("test assumes ruby-ext falls back to ruby; registry now says %q", got)
	}

	profiles := t.TempDir()
	// The fallback (ruby) ships a Dockerfile; the first profile (ruby-ext) does
	// not, so its EnsureImage fails the read before any runtime call.
	if err := os.MkdirAll(filepath.Join(profiles, "ruby"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profiles, "ruby", "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Stub docker: `image inspect` exits 0 so ruby resolves from the local cache
	// (no real build); anything else (e.g. resolveBaseDigest's `buildx`) exits
	// non-zero, which the callers already treat as a soft miss.
	binDir := t.TempDir()
	writeFakeBin(t, binDir, "docker", "#!/bin/sh\n[ \"$1\" = \"image\" ] && exit 0\nexit 1\n")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	d := ContainerRunner{ProfilesDir: profiles} // default Bin "docker" resolves to the stub

	var events []Event
	emit := func(e Event) { events = append(events, e) }

	// Request ruby-ext explicitly to skip detection and drive the build directly.
	name, _ := d.resolveProfile(context.Background(), "ruby-ext", t.TempDir(), "", emit)

	if name != "ruby" {
		t.Errorf("resolveProfile returned profile %q, want the ruby fallback", name)
	}
	var loggedFallback bool
	for _, e := range events {
		if strings.Contains(e.Text, "falling back to ruby") {
			loggedFallback = true
		}
	}
	if !loggedFallback {
		t.Errorf("expected a %q log line; got events %v", "falling back to ruby", events)
	}
}

func TestUsesEgressSidecar(t *testing.T) {
	// Rootless podman and Docker Desktop need a sidecar under --hardened because
	// their internal networks cannot reach the host proxy.
	rootlessHardened := ContainerRunner{Hardened: true, Runtime: ContainerRuntime{Bin: "podman", Rootless: true}}
	if !rootlessHardened.usesEgressSidecar() {
		t.Error("rootless podman + --hardened must use the egress sidecar")
	}
	desktopHardened := ContainerRunner{Hardened: true, Runtime: ContainerRuntime{Bin: "docker", DockerDesktop: true, Version: "24.0.7"}}
	if !desktopHardened.usesEgressSidecar() {
		t.Error("Docker Desktop + --hardened must use the egress sidecar")
	}
	for _, d := range []ContainerRunner{
		{Hardened: true, Runtime: ContainerRuntime{Bin: "docker", Version: "24.0.7"}},      // Docker Engine hardened
		{Hardened: true, Runtime: ContainerRuntime{Bin: "podman"}},                         // rootful podman hardened
		{Hardened: true, Runtime: ContainerRuntime{Bin: runtimeApple}},                     // apple hardened -> host proxy, NOT a sidecar
		{Runtime: ContainerRuntime{Bin: "podman", Rootless: true}},                         // rootless but not hardened
		{Runtime: ContainerRuntime{Bin: "docker", DockerDesktop: true, Version: "24.0.7"}}, // Desktop without hardened
	} {
		if d.usesEgressSidecar() {
			t.Errorf("did not expect a sidecar for %+v", d)
		}
	}
}

func TestProxySidecarRunArgs(t *testing.T) {
	d := ContainerRunner{
		Runtime:  ContainerRuntime{Bin: "podman", Rootless: true},
		Hardened: true,
		Egress: EgressSidecarConfig{
			Token:     "tok",
			Allow:     []string{"*.anthropic.com", "host.docker.internal"},
			APIPort:   "8080",
			GatewayIP: "192.0.2.9",
		},
	}
	args := d.proxySidecarRunArgs("scrutineer-proxy-7", "scrutineer-hardened-7")

	if len(args) < 2 || !slices.Equal(args[:2], []string{"run", "--http-proxy=false"}) {
		t.Errorf("podman sidecar must disable host proxy inheritance: %v", args)
	}
	// Detached and locked down -- the sidecar runs scrutineer's own trusted code
	// but gets the same defense-in-depth as the scan container.
	if !slices.Contains(args, "-d") {
		t.Errorf("sidecar must be detached: %v", args)
	}
	if slices.Contains(args, "--rm") {
		t.Errorf("sidecar must NOT use --rm, or its logs vanish on an early exit: %v", args)
	}
	if !hasAdjacent(args, "--name", "scrutineer-proxy-7") {
		t.Errorf("missing --name: %v", args)
	}
	if !hasAdjacent(args, "--cap-drop", "ALL") || !hasAdjacent(args, "--security-opt", "no-new-privileges") || !slices.Contains(args, "--read-only") {
		t.Errorf("sidecar not locked down: %v", args)
	}
	// Host-gateway wired to the resolved IPv4 so it can reach the host skill API.
	if !hasAdjacent(args, "--add-host", HostGatewayAlias+":192.0.2.9") {
		t.Errorf("missing host-gateway add-host: %v", args)
	}
	// Must start on the per-scan --internal network so it is the sidecar's
	// FIRST interface -- the one the first-iface listen keyword binds to. The
	// default bridge (egress leg) is connected by startProxySidecar afterwards
	// and must never appear here, or the listener would face it.
	if !hasAdjacent(args, "--network", "scrutineer-hardened-7") {
		t.Errorf("sidecar must start on the per-scan --internal network: %v", args)
	}
	if hasAdjacent(args, "--network", "podman") {
		t.Errorf("the egress leg must be connected after launch, not at run time: %v", args)
	}
	// Config via env; the listen host is the keyword the sidecar resolves to its
	// --internal leg, not an all-interfaces bind.
	for _, kv := range []string{
		"SCRUTINEER_PROXY_TOKEN=tok",
		"SCRUTINEER_PROXY_ALLOW=*.anthropic.com,host.docker.internal",
		"SCRUTINEER_PROXY_API_HOST=192.0.2.9",
		"SCRUTINEER_PROXY_API_PORT=8080",
		"SCRUTINEER_PROXY_LISTEN=" + SidecarListenFirstIface + ":3128",
	} {
		if !hasAdjacent(args, "-e", kv) {
			t.Errorf("missing env %q in %v", kv, args)
		}
	}
	// Runs the DEFAULT runner image (which carries the scrutineer binary) and
	// requires the patched API CONNECT policy. An older image rejects the flag
	// and exits instead of silently running a vulnerable sidecar.
	tail := args[len(args)-5:]
	wantTail := []string{"--", DefaultRunnerImage, "scrutineer", "proxy", "--require-capability=" + ProxyCapabilityDenyAPIConnect}
	if !reflect.DeepEqual(tail, wantTail) {
		t.Errorf("sidecar command tail = %v, want %v", tail, wantTail)
	}
	// No host bind mounts and no keep-id: the sidecar touches no host files.
	for _, a := range args {
		if a == "-v" || strings.HasPrefix(a, "--userns") {
			t.Errorf("sidecar must not bind-mount or keep-id: %q in %v", a, args)
		}
	}
}

func TestNoteworthyProxyLogLine(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{`time=2026-06-27T00:00:00Z level=WARN msg="egress denied" method=CONNECT host=evil.test`, true},
		{`time=2026-06-27T00:00:00Z level=ERROR msg="something broke"`, true},
		{`time=2026-06-27T00:00:00Z level=INFO msg="egress proxy listening" addr=:3128`, false},
		{`time=2026-06-27T00:00:00Z level=INFO msg="egress proxy: waiting for host skill API"`, false},
		{"", false},
	}
	for _, c := range cases {
		if got := noteworthyProxyLogLine(c.line); got != c.want {
			t.Errorf("noteworthyProxyLogLine(%q) = %v, want %v", c.line, got, c.want)
		}
	}
}

func TestEmitProxyLogLines(t *testing.T) {
	// Capture-on-teardown must surface the sidecar's denials/failures into the
	// scan record but drop routine INFO chatter, each prefixed so it's traceable.
	out := []byte(strings.Join([]string{
		`time=t level=INFO msg="egress proxy listening" addr=:3128`,
		`time=t level=WARN msg="egress denied" method=CONNECT host=evil.test`,
		``,
		`time=t level=ERROR msg="upstream unreachable"`,
		`time=t level=INFO msg="waiting for host skill API"`,
	}, "\n"))

	var got []string
	emitProxyLogLines(out, func(e Event) {
		// KindEgress, not KindText: these are scrutineer's lines, emitted after
		// the harness exited, and a consumer reading the agent's last words
		// must be able to tell them apart.
		if e.Kind != KindEgress {
			t.Errorf("unexpected event kind %v", e.Kind)
		}
		got = append(got, e.Text)
	})

	want := []string{
		`egress-proxy: time=t level=WARN msg="egress denied" method=CONNECT host=evil.test`,
		`egress-proxy: time=t level=ERROR msg="upstream unreachable"`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("emitProxyLogLines emitted\n  %v\nwant\n  %v", got, want)
	}
}

func TestVerifyProxyBinary_NoopWhenImageAbsent(t *testing.T) {
	// The smoke test must never block startup when there is no image to run: an
	// empty image short-circuits, and an image not present locally is skipped
	// (the first scan pulls it and would surface any problem then). Both return
	// nil without depending on a runtime being installed.
	if err := VerifyProxyBinary(context.Background(), ContainerRuntime{Bin: "docker"}, ""); err != nil {
		t.Errorf("empty image must be a no-op, got %v", err)
	}
	if err := VerifyProxyBinary(context.Background(), ContainerRuntime{Bin: "docker"}, "scrutineer-nonexistent-test-image:does-not-exist"); err != nil {
		t.Errorf("absent image must be a no-op, got %v", err)
	}
}

func TestProxyBinaryCheckRequiresConnectPolicyBeforeHelp(t *testing.T) {
	args := proxyBinaryCheckArgs(ContainerRuntime{Bin: "docker"}, "runner:test")
	tail := args[len(args)-6:]
	want := []string{"--", "runner:test", "scrutineer", "proxy", "--require-capability=" + ProxyCapabilityDenyAPIConnect, "-h"}
	if !reflect.DeepEqual(tail, want) {
		t.Fatalf("proxy binary check tail = %v, want %v", tail, want)
	}
}

func TestStartProxySidecar_RequiresGatewayIP(t *testing.T) {
	// An unresolved host-gateway means the sidecar cannot reach the host API, so
	// the scan must be refused before any container is launched (fail closed).
	d := ContainerRunner{
		Runtime:  ContainerRuntime{Bin: "podman", Rootless: true},
		Hardened: true,
		Egress:   EgressSidecarConfig{Token: "t", Allow: []string{"x"}, APIPort: "8080"}, // GatewayIP empty
	}
	if _, _, err := d.startProxySidecar(SkillJob{ScanID: 7}, "scrutineer-hardened-7"); err == nil {
		t.Fatal("expected an error when the host-gateway IPv4 is unresolved")
	}
}

func TestStartProxySidecar_ConnectsRuntimeBridge(t *testing.T) {
	tests := []struct {
		name    string
		runtime ContainerRuntime
		bridge  string
	}{
		{"docker desktop", ContainerRuntime{Bin: "docker", DockerDesktop: true}, "bridge"},
		{"rootless podman", ContainerRuntime{Bin: "podman", Rootless: true}, "podman"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			logPath := filepath.Join(t.TempDir(), "runtime.log")
			script := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" >> %q
if [ "$1" = inspect ]; then printf '192.0.2.10\n'; fi
`, filepath.ToSlash(logPath))
			writeFakeBin(t, binDir, tc.runtime.Bin, script)
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			d := ContainerRunner{
				Runtime:  tc.runtime,
				Hardened: true,
				Egress: EgressSidecarConfig{
					Token: "t", Allow: []string{"example.com"}, APIPort: "8080", GatewayIP: "192.0.2.1",
				},
			}
			endpoint, cleanup, err := d.startProxySidecar(SkillJob{ScanID: 7}, "scrutineer-hardened-7")
			if err != nil {
				t.Fatal(err)
			}
			cleanup()
			if endpoint != "192.0.2.10:3128" {
				t.Fatalf("endpoint = %q", endpoint)
			}
			log, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			want := "network connect -- " + tc.bridge + " scrutineer-proxy-7"
			if !strings.Contains(string(log), want) {
				t.Fatalf("runtime log missing %q:\n%s", want, log)
			}
		})
	}
}

func TestSidecarReachArgs(t *testing.T) {
	// Probe (b), sidecar variant: curl the sidecar by IP:port on the --internal
	// network without relying on its DNS; no --add-host.
	args := sidecarReachArgs(ContainerRuntime{Bin: runtimePodman}, "scrutineer-hardened-7", "10.89.1.2:3128", "img:latest")
	if len(args) < 2 || !slices.Equal(args[:2], []string{"run", "--http-proxy=false"}) {
		t.Errorf("podman reach probe must disable host proxy inheritance: %v", args)
	}
	if !hasAdjacent(args, "--network", "scrutineer-hardened-7") {
		t.Errorf("missing --network: %v", args)
	}
	if !hasAdjacent(args, "--cap-drop", "ALL") {
		t.Errorf("missing --cap-drop ALL: %v", args)
	}
	for _, a := range args {
		if a == "--add-host" {
			t.Errorf("sidecar reach probe must not wire --add-host: %v", args)
		}
	}
	if !strings.Contains(strings.Join(args, " "), "http://10.89.1.2:3128/") {
		t.Errorf("reach probe should curl the sidecar endpoint: %v", args)
	}
}

func TestBuildRunArgs_SidecarProxyURL(t *testing.T) {
	// In sidecar mode HTTPS_PROXY points at the sidecar by IP on the --internal
	// network, built per-scan from the endpoint -- NOT the process-wide host
	// proxy URL, which must not leak into the scan.
	d := ContainerRunner{
		Hardened: true,
		Runtime:  ContainerRuntime{Bin: "podman", Rootless: true},
		ProxyURL: "http://scrutineer:tok@host.docker.internal:55000",
		Egress:   EgressSidecarConfig{Token: "tok"},
	}
	hn := hardenedNet{name: "scrutineer-hardened-7", proxyEndpoint: "10.89.1.2:3128", proxyName: "scrutineer-proxy-7"}
	args := d.buildRunArgs("img:latest", hn, "")

	// The sidecar path regenerates the proxy URL via ProxyURLForEndpoint
	// against the sidecar's own IP:port; it does not carry the host-proxy
	// URL through. The basic-auth username is harness/egress's constant.
	want := ProxyURLForEndpoint("tok", "10.89.1.2:3128")
	for _, key := range []string{
		"HTTPS_PROXY", "https_proxy",
		"HTTP_PROXY", "http_proxy",
		"ALL_PROXY", "all_proxy",
	} {
		env := key + "=" + want
		if !hasAdjacent(args, "-e", env) {
			t.Errorf("expected sidecar %s in %v", env, args)
		}
	}
	for _, env := range []string{"NO_PROXY=", "no_proxy="} {
		if !hasAdjacent(args, "-e", env) {
			t.Errorf("expected empty proxy exclusion %s in %v", env, args)
		}
	}
	if !slices.Contains(args, "--http-proxy=false") {
		t.Errorf("podman host proxy inheritance is enabled: %v", args)
	}
	for _, a := range args {
		if strings.Contains(a, "host.docker.internal:55000") {
			t.Errorf("host-proxy URL leaked into a sidecar scan: %q", a)
		}
	}
	// The scan still attaches the per-scan --internal network.
	if !hasAdjacent(args, "--network", "scrutineer-hardened-7") {
		t.Errorf("missing per-scan --internal network: %v", args)
	}
}

func TestBuildRunArgs_HostProxyURLWhenNoSidecar(t *testing.T) {
	// With no sidecar endpoint the scan uses the process-wide host proxy URL,
	// exactly as docker/rootful hardened and non-hardened scans do today.
	d := ContainerRunner{ProxyURL: "http://scrutineer:tok@host.docker.internal:55000"}
	args := d.buildRunArgs("img:latest", hardenedNet{}, "")
	want := "http://scrutineer:tok@host.docker.internal:55000"
	for _, key := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if !hasAdjacent(args, "-e", key+"="+want) {
			t.Errorf("expected %s host proxy URL in %v", key, args)
		}
	}
}

func TestBuildRunArgs_PodmanWithoutProxyRejectsInheritedHostProxy(t *testing.T) {
	d := ContainerRunner{Runtime: ContainerRuntime{Bin: runtimePodman}}
	args := d.buildRunArgs("img:latest", hardenedNet{}, "")
	if !slices.Contains(args, "--http-proxy=false") {
		t.Errorf("podman host proxy inheritance is enabled: %v", args)
	}
	if !hasAdjacent(args, "--network", "none") {
		t.Errorf("unproxied container did not fail closed: %v", args)
	}
}

func TestHardenedNetworkCreateArgs(t *testing.T) {
	tests := []struct {
		name           string
		runtime        ContainerRuntime
		wantDisableDNS bool
	}{
		{"docker desktop", ContainerRuntime{Bin: "docker", DockerDesktop: true}, false},
		{"docker engine", ContainerRuntime{Bin: "docker"}, false},
		{"rootful podman", ContainerRuntime{Bin: "podman"}, false},
		{"rootless podman", ContainerRuntime{Bin: "podman", Rootless: true}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := hardenedNetworkCreateArgs(tc.runtime, "scrutineer-hardened-9")
			if !slices.Contains(args, "--internal") {
				t.Errorf("missing --internal: %v", args)
			}
			if got := slices.Contains(args, "--disable-dns"); got != tc.wantDisableDNS {
				t.Errorf("--disable-dns present = %v, want %v: %v", got, tc.wantDisableDNS, args)
			}
			if tail := args[len(args)-2:]; tail[0] != "--" || tail[1] != "scrutineer-hardened-9" {
				t.Errorf("name must be the final arg after --: %v", args)
			}
		})
	}
}

func TestProxySidecarName_UniquePerScanID(t *testing.T) {
	if a, b := proxySidecarName("1"), proxySidecarName("2"); a == b {
		t.Errorf("names collided: %q == %q", a, b)
	}
	if got := proxySidecarName(SkillJob{ScanID: 7}.isolationKey()); got != "scrutineer-proxy-7" {
		t.Errorf("proxySidecarName(scan 7) = %q, want scrutineer-proxy-7", got)
	}
	if got := proxySidecarName(SkillJob{IsolationKey: "chat-7"}.isolationKey()); got != "scrutineer-proxy-chat-7" {
		t.Errorf("proxySidecarName(chat 7) = %q, want scrutineer-proxy-chat-7", got)
	}
}

func TestParseProxySidecarNames_KeepsStrictPrefixOnly(t *testing.T) {
	out := []byte("scrutineer-proxy-1\nscrutineer-proxy-42\nmy-scrutineer-proxy-x\nunrelated\n\n")
	got := parseProxySidecarNames(out)
	want := []string{"scrutineer-proxy-1", "scrutineer-proxy-42"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseProxySidecarNames = %v, want %v", got, want)
	}
	if names := parseProxySidecarNames([]byte("   \n")); names != nil {
		t.Errorf("empty input should yield nil, got %v", names)
	}
}

func TestResolveProfile_refusesDetectionPathLeavingWorkspace(t *testing.T) {
	outside := t.TempDir()
	work := t.TempDir()
	src := filepath.Join(work, "src")
	if err := os.MkdirAll(filepath.Join(src, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../..", filepath.Join(src, "pkg", "up")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nowhere", filepath.Join(src, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(work, "sibling"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../sibling", filepath.Join(src, "inside")); err != nil {
		t.Fatal(err)
	}

	var seen []string
	d := ContainerRunner{
		ProfilesDir: t.TempDir(),
		detectProfile: func(_ context.Context, _ ContainerRuntime, _, srcDir string, _ bool) Profile {
			seen = append(seen, srcDir)
			return Profile{}
		},
	}
	var events []string
	emit := func(e Event) { events = append(events, e.Text) }

	for _, subPath := range []string{"escape", "escape/deeper", "pkg/up", "dangling"} {
		d.resolveProfile(context.Background(), "", src, subPath, emit)
	}
	// The whole checkout swapped for a link is refused the same way.
	swapped := filepath.Join(work, "swapped-src")
	if err := os.Symlink(outside, swapped); err != nil {
		t.Fatal(err)
	}
	d.resolveProfile(context.Background(), "", swapped, "", emit)
	if len(seen) != 0 {
		t.Errorf("detection ran against a path leaving the workspace: %q", seen)
	}
	if len(events) != 5 {
		t.Fatalf("expected one refusal per escaping path, got %q", events)
	}
	for _, e := range events {
		if !strings.Contains(e, "using default") {
			t.Errorf("refusal not reported as a default fallback: %q", e)
		}
	}

	// A link that stays inside the workspace, and a sub-path that does not
	// exist, still reach detection as before.
	d.resolveProfile(context.Background(), "", src, "inside", emit)
	d.resolveProfile(context.Background(), "", src, "pkg/missing", emit)
	want := []string{filepath.Join(src, "inside"), filepath.Join(src, "pkg", "missing")}
	if !reflect.DeepEqual(seen, want) {
		t.Errorf("detection paths = %q, want %q", seen, want)
	}
}

func TestEgressPolicy_noPolicyScanArgsUnchanged(t *testing.T) {
	base := ContainerRunner{
		Hardened: true,
		Runtime:  ContainerRuntime{Bin: "docker", Version: "24.0.7"},
		ProxyURL: "http://scrutineer:tok@host.docker.internal:55000",
	}
	withPolicies := base
	withPolicies.EgressPolicies = map[string][]EgressGrant{"other": {{Host: "a.example.com", Ports: []string{"443"}}}}
	emit, events := collectEvents()
	got, cleanup, err := withPolicies.applyEgressPolicy(SkillJob{Name: "plain"}, emit)
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	hn := hardenedNet{name: "scrutineer-hardened-1"}
	if !slices.Equal(got.buildRunArgs("img", hn, ""), base.buildRunArgs("img", hn, "")) {
		t.Error("a skill without a policy got different container args")
	}
	if len(events()) != 0 {
		t.Errorf("unexpected events: %v", events())
	}
}

func TestEgressSidecarEnv_grantsOnlyWhenSet(t *testing.T) {
	cfg := EgressSidecarConfig{Token: "tok", Allow: []string{"x.test"}, APIPort: "8080", GatewayIP: "192.0.2.9"}
	for _, kv := range EgressSidecarEnv(cfg, ":3128") {
		if strings.HasPrefix(kv, "SCRUTINEER_PROXY_GRANTS=") {
			t.Errorf("no-grant sidecar env carries %q", kv)
		}
	}
	cfg.Grants = []EgressGrant{{Host: "a.example.com", Ports: []string{"443", "8443"}}}
	if !slices.Contains(EgressSidecarEnv(cfg, ":3128"), "SCRUTINEER_PROXY_GRANTS=a.example.com:443|8443") {
		t.Errorf("grants missing from env: %v", EgressSidecarEnv(cfg, ":3128"))
	}
}

func TestProxySidecarRunArgs_requiredCapabilities(t *testing.T) {
	d := ContainerRunner{Runtime: ContainerRuntime{Bin: "podman", Rootless: true}, Hardened: true, Egress: EgressSidecarConfig{Token: "tok", GatewayIP: "192.0.2.9"}}
	args := d.proxySidecarRunArgs("p", "n")
	if got := args[len(args)-1]; got != "--require-capability=deny-api-connect-v1" {
		t.Errorf("no-grant capability arg = %q", got)
	}
	d.Egress.Grants = []EgressGrant{{Host: "a.example.com", Ports: []string{"443"}}}
	args = d.proxySidecarRunArgs("p", "n")
	if got := args[len(args)-1]; got != "--require-capability=deny-api-connect-v1,egress-port-grants-v1" {
		t.Errorf("grant capability arg = %q", got)
	}
}

func TestProxyBinaryCheckArgs_extraCapabilities(t *testing.T) {
	rt := ContainerRuntime{Bin: "docker"}
	if args := proxyBinaryCheckArgs(rt, "img"); !slices.Contains(args, "--require-capability=deny-api-connect-v1") {
		t.Errorf("default check args: %v", args)
	}
	if args := proxyBinaryCheckArgs(rt, "img", ProxyCapabilityEgressPortGrants); !slices.Contains(args, "--require-capability=deny-api-connect-v1,egress-port-grants-v1") {
		t.Errorf("grant check args: %v", args)
	}
}

// resumeHarness asks the fake runtime to resume through its argv and reads
// Claude's stream, so the runtime script decides whether a session loads.
type resumeHarness struct{ dockerNoopHarness }

func (resumeHarness) Args(j harness.Job) []string {
	if j.ResumeSessionID != "" {
		return []string{"resume-" + j.ResumeSessionID}
	}
	return []string{"fresh-" + j.Prompt}
}

func (resumeHarness) ParseStream(r io.Reader, emit func(Event)) { ClaudeHarness{}.ParseStream(r, emit) }

// The fake runtime fails a resume before any init event and starts a fresh
// run as session "fresh-sess".
func TestRunSkill_ResumeFallsBackToFresh(t *testing.T) {
	for name, tc := range map[string]struct {
		sj        SkillJob
		wantFresh bool
	}{
		"fresh prompt":       {SkillJob{Prompt: "framing", ResumePrompt: "and then?"}, true},
		"resume prompt only": {SkillJob{ResumePrompt: "repair report.json"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			recordDir := t.TempDir()
			t.Setenv("RECORD_DIR", recordDir)
			script := "#!/bin/sh\n" +
				"case \"$*\" in\n" +
				"  *resume-dead*) echo 'No conversation found with session ID: dead'; exit 1 ;;\n" +
				"  *fresh-*) printf '%s\\n' \"$*\" >> \"$RECORD_DIR/fresh\"; echo '{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"fresh-sess\"}' ;;\n" +
				"esac\n" +
				"exit 0\n"
			runtimePath := writeFakeBin(t, t.TempDir(), "runtime", script)
			d := ContainerRunner{Runtime: ContainerRuntime{Bin: runtimePath}, Harness: resumeHarness{}}
			work := t.TempDir()
			if err := os.MkdirAll(filepath.Join(work, "src"), 0o755); err != nil {
				t.Fatal(err)
			}
			sj := tc.sj
			sj.WorkRoot, sj.SrcReady, sj.Name, sj.ResumeSessionID = work, true, "noop", "dead"

			res, err := d.RunSkill(t.Context(), sj, func(Event) {})
			_, statErr := os.Stat(filepath.Join(recordDir, "fresh"))
			if tc.wantFresh {
				if err != nil || res.SessionID != "fresh-sess" || statErr != nil {
					t.Fatalf("RunSkill = %+v, %v, fresh run: %v", res, err, statErr)
				}
				return
			}
			if err == nil || res.SessionID != "" || statErr == nil {
				t.Fatalf("RunSkill = %+v, %v, want the failed resume and no fresh run", res, err)
			}
		})
	}
}
