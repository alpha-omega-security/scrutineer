package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "scrutineer.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDatabase(t *testing.T) {
	for _, tc := range []struct {
		name, block, driver string
		wantError           bool
	}{
		{name: "default", block: "{}"},
		{name: "sqlite", block: "database: {driver: sqlite}", driver: "sqlite"},
		{name: "postgres", block: "database: {driver: postgres, dsn: 'host=localhost dbname=scrutineer'}", driver: "postgres"},
		{name: "missing dsn", block: "database: {driver: postgres}", wantError: true},
		{name: "unknown driver", block: "database: {driver: mysql}", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(write(t, tc.block))
			if (err != nil) != tc.wantError {
				t.Fatalf("Load error = %v", err)
			}
			if err == nil && cfg.Database.Driver != tc.driver {
				t.Fatalf("driver = %q, want %q", cfg.Database.Driver, tc.driver)
			}
		})
	}
}

func TestLoadAkrites(t *testing.T) {
	c, err := Load(write(t, "akrites:\n  submission_token: secret\n  base_url: https://intake.example\n  email: reporter@example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := c.Akrites.Endpoint()
	if err != nil || !c.Akrites.Enabled() || endpoint != "https://intake.example/v1/reports" || c.Akrites.Email != "reporter@example.com" {
		t.Fatalf("incorrect Akrites config, endpoint=%q err=%v", endpoint, err)
	}
	for _, base := range []string{"http://intake.example", "http://localhost", "https://user:password@intake.example", "https://intake.example/path", "https://intake.example?token=secret", "https://intake.example#fragment", "://invalid"} {
		if _, err := Load(write(t, "akrites:\n  base_url: "+base+"\n")); err == nil {
			t.Errorf("accepted base_url %q", base)
		}
	}
	c, err = Load(write(t, "akrites: {}\n"))
	if err != nil || c.Akrites.Enabled() {
		t.Fatalf("empty config enabled, err=%v", err)
	}
}

func TestLoad_absentDefaultPathIsNoError(t *testing.T) {
	// ./scrutineer.yaml doesn't exist in a t.TempDir CWD. Switch into one.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(cwd) }()
	_ = os.Chdir(t.TempDir())

	c, err := Load("")
	if err != nil {
		t.Fatalf("err=%v, want nil", err)
	}
	if c != nil {
		t.Errorf("config=%+v, want nil", c)
	}
}

func TestLoad_explicitMissingPathIsError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Error("expected error for explicit missing path")
	}
}

func TestLoad_identityPlugins(t *testing.T) {
	c, err := Load(write(t, `
identity_plugins:
  - 1p
  - provider-b
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1p", "provider-b"}
	if !slices.Equal(c.IdentityPlugins, want) {
		t.Errorf("identity_plugins = %v, want %v", c.IdentityPlugins, want)
	}
}

func TestLoad_modelProxy(t *testing.T) {
	c, err := Load(write(t, "model_proxy: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.ModelProxy == nil || !*c.ModelProxy {
		t.Errorf("model_proxy: %v", c.ModelProxy)
	}
	c, err = Load(write(t, "addr: 127.0.0.1:8080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.ModelProxy != nil {
		t.Errorf("model_proxy unset in the file but parsed as %v", *c.ModelProxy)
	}
}

func TestLoad_parsesFields(t *testing.T) {
	path := write(t, `
addr: 0.0.0.0:9000
data: /var/lib/scrutineer
effort: medium
default_model: claude-sonnet-5
models:
  - name: Sonnet 5
    id:   claude-sonnet-5
    tier: mid
  - name: Opus
    id:   claude-opus-4-8
skills:
  - ./skills
  - /srv/skills
skills_repo: https://github.com/org/skills
backend: codex
no_container: true
hardened: true
runner_image: custom-runner
egress_allow:
  - artifactory.internal
  - "*.mycorp.net"
concurrency: 8
clone: full
scan_timeout: 30m
max_turns: 200
fork_org: fork-central
metadata_dir: .ossprey/
vince:
  base_url: https://kb.cert.example
  api_key: secret-token
  reporter:
    name: Alice Researcher
    organization: Example Security
    email: alice@example.com
    phone: "+44 20 7946 0958"
    pgp_key: https://example.com/alice.asc
`)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "0.0.0.0:9000" || c.DefaultModel != "claude-sonnet-5" {
		t.Errorf("flat fields: %+v", c)
	}
	if len(c.Models) != 2 || c.Models[0].Name != "Sonnet 5" || c.Models[0].Tier != "mid" || c.Models[1].Tier != "" {
		t.Errorf("models: %+v", c.Models)
	}
	if len(c.Skills) != 2 {
		t.Errorf("skills: %+v", c.Skills)
	}
	if c.Backend != "codex" {
		t.Errorf("backend: %q, want codex", c.Backend)
	}
	if c.NoContainer == nil || !*c.NoContainer {
		t.Errorf("no_container: %v", c.NoContainer)
	}
	if c.Hardened == nil || !*c.Hardened {
		t.Errorf("hardened: %v", c.Hardened)
	}
	if c.Concurrency != 8 {
		t.Errorf("concurrency: %d", c.Concurrency)
	}
	if len(c.EgressAllow) != 2 || c.EgressAllow[0] != "artifactory.internal" || c.EgressAllow[1] != "*.mycorp.net" {
		t.Errorf("egress_allow: %+v", c.EgressAllow)
	}
	if c.Clone != "full" {
		t.Errorf("clone: %q, want full", c.Clone)
	}
	if c.ScanTimeout != "30m" || c.MaxTurns != 200 {
		t.Errorf("scan_timeout=%q max_turns=%d", c.ScanTimeout, c.MaxTurns)
	}
	if c.ForkOrg != "fork-central" {
		t.Errorf("fork_org=%q, want fork-central", c.ForkOrg)
	}
	if c.MetadataDir != ".ossprey/" {
		t.Errorf("metadata_dir=%q, want .ossprey/", c.MetadataDir)
	}
	if c.VINCE.BaseURL != "https://kb.cert.example" || c.VINCE.APIKey != "secret-token" {
		t.Errorf("vince endpoint config: %+v", c.VINCE)
	}
	if c.VINCE.Reporter.Name != "Alice Researcher" ||
		c.VINCE.Reporter.Organization != "Example Security" ||
		c.VINCE.Reporter.Email != "alice@example.com" ||
		c.VINCE.Reporter.Phone != "+44 20 7946 0958" ||
		c.VINCE.Reporter.PGPKey != "https://example.com/alice.asc" {
		t.Errorf("vince reporter config: %+v", c.VINCE.Reporter)
	}
}

func TestLoad_maxAgentAPIOpenScansPerRepository(t *testing.T) {
	c, err := Load(write(t, "max_agent_api_open_scans_per_repository: 32\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxAgentAPIOpenScansPerRepository != 32 {
		t.Errorf("max_agent_api_open_scans_per_repository: %d", c.MaxAgentAPIOpenScansPerRepository)
	}
}

func TestLoad_codexFields(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		get  func(*Config) string
		want string
	}{
		{"auth_file", "codex:\n  auth_file: /var/lib/scrutineer/codex-rubygems/auth.json\n", func(c *Config) string { return c.Codex.AuthFile }, "/var/lib/scrutineer/codex-rubygems/auth.json"},
		{"cyber_access_program", "codex:\n  cyber_access_program: daybreak_blue\n", func(c *Config) string { return c.Codex.CyberAccessProgram }, "daybreak_blue"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(write(t, tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if got := tc.get(c); got != tc.want {
				t.Errorf("codex.%s: %q", tc.name, got)
			}
		})
	}
}

func TestLoad_parsesOpencodeProviders(t *testing.T) {
	c, err := Load(write(t, `
opencode:
  providers:
    groq:
      api_key_env: GROQ_API_KEY
      egress_allow:
        - api.groq.com
    ollama:
      config_file: ./opencode/ollama.json
      host_port: 11434
    kiro:
      runner_image: registry.example/kiro@sha256:abc
      config_file: ./opencode/kiro.json
      pass_env:
        - KIRO_API_KEY
      required_binaries:
        - kiro-cli
      egress_allow:
        - q.us-east-1.amazonaws.com
      state_dir: /var/lib/scrutineer/opencode/kiro
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Opencode.Providers["groq"]; got.APIKeyEnv != "GROQ_API_KEY" || !slices.Equal(got.EgressAllow, []string{"api.groq.com"}) {
		t.Errorf("opencode groq provider: %+v", got)
	}
	if got := c.Opencode.Providers["ollama"]; got.HostPort != 11434 || len(got.EgressAllow) != 0 {
		t.Errorf("opencode ollama provider: %+v", got)
	}
	if got := c.Opencode.Providers["kiro"]; got.RunnerImage == "" || got.ConfigFile != "./opencode/kiro.json" ||
		!slices.Equal(got.PassEnv, []string{"KIRO_API_KEY"}) || !slices.Equal(got.RequiredBinaries, []string{"kiro-cli"}) || got.StateDir == "" {
		t.Errorf("opencode kiro provider: %+v", got)
	}
}

func TestLoad_rejectsInvalidOpencodeProviders(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "provider id",
			yaml: "opencode:\n  providers:\n    'bad/provider': {}\n",
			want: "invalid provider id",
		},
		{
			name: "api key env",
			yaml: "opencode:\n  providers:\n    groq:\n      api_key_env: 'BAD=VALUE'\n",
			want: "invalid environment variable",
		},
		{
			name: "reserved env",
			yaml: "opencode:\n  providers:\n    groq:\n      pass_env: [HTTPS_PROXY]\n",
			want: "managed by scrutineer",
		},
		{
			name: "api key variable",
			yaml: "opencode:\n  providers:\n    groq:\n      api_key_env: GROQ_API_KEY\n      pass_env: [SCRUTINEER_OPENCODE_API_KEY]\n      egress_allow: [api.groq.com]\n",
			want: "managed by scrutineer",
		},
		{
			name: "state and inline key",
			yaml: "opencode:\n  providers:\n    xai:\n      api_key_env: XAI_API_KEY\n      state_dir: ./xai-state\n",
			want: "cannot be combined",
		},
		{
			name: "egress url",
			yaml: "opencode:\n  providers:\n    groq:\n      egress_allow: [https://api.groq.com]\n",
			want: "must be a hostname",
		},
		{
			name: "missing egress",
			yaml: "opencode:\n  providers:\n    groq:\n      api_key_env: GROQ_API_KEY\n",
			want: "egress_allow or host_port is required",
		},
		{
			name: "host port range",
			yaml: "opencode:\n  providers:\n    ollama:\n      host_port: 99999\n",
			want: "out of range",
		},
		{
			name: "binary path",
			yaml: "opencode:\n  providers:\n    kiro:\n      required_binaries: [/usr/bin/kiro-cli]\n      egress_allow: [api.example.com]\n",
			want: "invalid executable name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want text %q", err, tc.want)
			}
		})
	}
}

func TestValidateOpencodeRejectsManagedEnvironment(t *testing.T) {
	for _, name := range []string{
		"OPENCODE_DISABLE_AUTOUPDATE",
		"OPENCODE_DISABLE_MODELS_FETCH",
		"OPENCODE_DISABLE_SHARE",
		"OPENCODE_PRINT_LOGS",
		"OPENCODE_LOG_LEVEL",
		"HTTPS_PROXY", "https_proxy",
		"HTTP_PROXY", "http_proxy",
		"ALL_PROXY", "all_proxy",
		"NO_PROXY", "no_proxy",
	} {
		t.Run(name, func(t *testing.T) {
			err := ValidateOpencode(Opencode{Providers: map[string]OpencodeProvider{
				"groq": {PassEnv: []string{name}, EgressAllow: []string{"api.groq.com"}},
			}})
			if err == nil || !strings.Contains(err.Error(), "managed by scrutineer") {
				t.Fatalf("ValidateOpencode error = %v", err)
			}
		})
	}
}

func TestLoad_hostSkills(t *testing.T) {
	c, err := Load(write(t, "host_skills:\n  - verify\n  - critic\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.HostSkills, []string{"verify", "critic"}) {
		t.Errorf("host_skills: %v", c.HostSkills)
	}
	c, err = Load(write(t, "addr: 127.0.0.1:1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.HostSkills) != 0 {
		t.Errorf("host_skills omitted: %v, want empty", c.HostSkills)
	}
}

func TestLoad_allowedHosts(t *testing.T) {
	c, err := Load(write(t, "allowed_hosts:\n  - scrutineer.internal\n  - Scrutineer-1.Example.com\n  - 10.0.0.5\n  - fd00::5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"scrutineer.internal", "Scrutineer-1.Example.com", "10.0.0.5", "fd00::5"}; !slices.Equal(c.AllowedHosts, want) {
		t.Errorf("allowed_hosts = %q, want %q", c.AllowedHosts, want)
	}

	for _, entry := range []string{"10.0.0.0/8", "scrutineer.internal:8080", "*.example.com", "[fd00::5]", "", "-bad.example"} {
		_, err := Load(write(t, "allowed_hosts:\n  - '"+entry+"'\n"))
		if err == nil || !strings.Contains(err.Error(), "allowed_hosts") {
			t.Errorf("allowed_hosts %q: err = %v, want an allowed_hosts error", entry, err)
		}
	}
}

func TestLoad_noContainerAlias(t *testing.T) {
	// no_docker is the retained pre-rename alias; Load folds it into NoContainer.
	aliasOnly, err := Load(write(t, "no_docker: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if aliasOnly.NoContainer == nil || !*aliasOnly.NoContainer {
		t.Errorf("no_docker alias did not set NoContainer: %v", aliasOnly.NoContainer)
	}

	// no_container is canonical and wins when both keys are present.
	both, err := Load(write(t, "no_container: false\nno_docker: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if both.NoContainer == nil || *both.NoContainer {
		t.Errorf("no_container should win over no_docker: %v", both.NoContainer)
	}
}

func TestLoad_profilesDirDistinguishesOmittedAndEmpty(t *testing.T) {
	omitted, err := Load(write(t, "addr: 127.0.0.1:8080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if omitted.ProfilesDir != nil {
		t.Fatalf("omitted profiles_dir = %q, want nil", *omitted.ProfilesDir)
	}

	disabled, err := Load(write(t, "profiles_dir: \"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if disabled.ProfilesDir == nil || *disabled.ProfilesDir != "" {
		t.Fatalf("empty profiles_dir = %v, want pointer to empty string", disabled.ProfilesDir)
	}

	selected, err := Load(write(t, "profiles_dir: /srv/scrutineer/profiles\n"))
	if err != nil {
		t.Fatal(err)
	}
	if selected.ProfilesDir == nil || *selected.ProfilesDir != "/srv/scrutineer/profiles" {
		t.Fatalf("selected profiles_dir = %v", selected.ProfilesDir)
	}
}

func TestLoad_ecosystemsEnrichmentDistinguishesOmittedAndFalse(t *testing.T) {
	omitted, err := Load(write(t, "addr: 127.0.0.1:8080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if omitted.EcosystemsEnrichment != nil {
		t.Fatalf("omitted ecosystems_enrichment = %v, want nil so the flag default stands", *omitted.EcosystemsEnrichment)
	}

	off, err := Load(write(t, "ecosystems_enrichment: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if off.EcosystemsEnrichment == nil || *off.EcosystemsEnrichment {
		t.Fatalf("ecosystems_enrichment: false = %v, want pointer to false", off.EcosystemsEnrichment)
	}
}

func TestLoad_modelBaseURLAlias(t *testing.T) {
	// anthropic_base_url is the retained pre-rename alias; Load folds it
	// into ModelBaseURL.
	aliasOnly, err := Load(write(t, "anthropic_base_url: https://x.test/v1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if aliasOnly.ModelBaseURL != "https://x.test/v1" {
		t.Errorf("anthropic_base_url alias did not set ModelBaseURL: %q", aliasOnly.ModelBaseURL)
	}
	// model_base_url is canonical and wins when both keys are present.
	both, err := Load(write(t, "model_base_url: https://new.test/v1\nanthropic_base_url: https://old.test/v1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if both.ModelBaseURL != "https://new.test/v1" {
		t.Errorf("model_base_url should win over anthropic_base_url: %q", both.ModelBaseURL)
	}
}

func TestParseScanTimeout(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"", 0, false},
		{"1h", time.Hour, false},
		{"30m", 30 * time.Minute, false},
		{"1h30m", 90 * time.Minute, false},
		{"0", 0, true},
		{"-5m", 0, true},
		{"banana", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseScanTimeout(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("ParseScanTimeout(%q) err = %v", tt.in, err)
		}
		if got != tt.want {
			t.Errorf("ParseScanTimeout(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestLoad_rejectsInvalidScanTimeout(t *testing.T) {
	path := write(t, "scan_timeout: nope\n")
	if _, err := Load(path); err == nil {
		t.Error("expected error for invalid scan_timeout value")
	}
}

func TestLoad_rejectsInvalidClone(t *testing.T) {
	path := write(t, "clone: fast\n")
	if _, err := Load(path); err == nil {
		t.Error("expected error for invalid clone value")
	}
}

func TestLoad_submoduleCredentialURLs(t *testing.T) {
	c, err := Load(write(t, "submodule_credential_urls:\n  - https://github.com/my-org\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://github.com/my-org"}; !slices.Equal(c.SubmoduleCredentialURLs, want) {
		t.Errorf("submodule_credential_urls = %q, want %q", c.SubmoduleCredentialURLs, want)
	}

	_, err = Load(write(t, "submodule_credential_urls:\n  - https://user:secret@github.com/my-org\n"))
	if err == nil {
		t.Fatal("expected error for credential URL with userinfo")
	}
	if !strings.Contains(err.Error(), "submodule_credential_urls") || strings.Contains(err.Error(), "secret") {
		t.Errorf("error = %v, want the key named and the secret redacted", err)
	}
}

func TestValidateRuntime(t *testing.T) {
	for _, name := range []string{"", "docker", "podman", "apple"} {
		if err := ValidateRuntime(name); err != nil {
			t.Errorf("ValidateRuntime(%q) = %v, want nil", name, err)
		}
	}
	if err := ValidateRuntime("containerd"); err == nil {
		t.Error("expected error for unknown runtime")
	}
}

func TestLoad_rejectsUnparseable(t *testing.T) {
	path := write(t, "addr: [this is not valid yaml: for a string")
	if _, err := Load(path); err == nil {
		t.Error("expected parse error")
	}
}

func TestLoad_rejectsInsecureVINCEBaseURL(t *testing.T) {
	path := write(t, "vince:\n  base_url: http://vince.example\n  api_key: secret\n")
	if _, err := Load(path); err == nil {
		t.Error("expected error for non-HTTPS VINCE base URL")
	}
}

func TestValidateTheme(t *testing.T) {
	for _, name := range []string{"", "claude", "ocean-breeze", "catppuccin", "sunset-horizon", "midnight-bloom", "northern-lights"} {
		if err := ValidateTheme(name); err != nil {
			t.Errorf("ValidateTheme(%q) = %v, want nil", name, err)
		}
	}
	if err := ValidateTheme("nope"); err == nil {
		t.Error("expected error for unknown theme")
	}
}

func TestLoad_rejectsInvalidTheme(t *testing.T) {
	path := write(t, "theme: nope\n")
	if _, err := Load(path); err == nil {
		t.Error("expected error for invalid theme value")
	}
}

func TestLoad_parsesThemeAndEffort(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		get  func(*Config) string
		want string
	}{
		{"theme", "theme: catppuccin\n", func(c *Config) string { return c.Theme }, "catppuccin"},
		{"effort", "effort: max\n", func(c *Config) string { return c.Effort }, "max"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(write(t, tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if got := tc.get(c); got != tc.want {
				t.Errorf("%s=%q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestValidateEffort(t *testing.T) {
	for _, name := range []string{"", "low", "medium", "high", "xhigh", "max"} {
		if err := ValidateEffort(name); err != nil {
			t.Errorf("ValidateEffort(%q) = %v, want nil", name, err)
		}
	}
	if err := ValidateEffort("superhigh"); err == nil {
		t.Error("expected error for unknown effort")
	}
}

func TestLoad_rejectsInvalidEffort(t *testing.T) {
	path := write(t, "effort: superhigh\n")
	if _, err := Load(path); err == nil {
		t.Error("expected error for invalid effort value")
	}
}

func TestLoad_parsesEgressPolicies(t *testing.T) {
	c, err := Load(write(t, `
egress_policies:
  metadata:
    allow:
      - API.Ecosyste.ms:443
      - "*.example.com:8443"
`))
	if err != nil {
		t.Fatal(err)
	}
	got := c.EgressPolicies["metadata"].Allow
	if len(got) != 2 || got[0] != "API.Ecosyste.ms:443" || got[1] != "*.example.com:8443" {
		t.Errorf("egress_policies.metadata.allow = %v", got)
	}
}

func TestLoad_rejectsInvalidEgressPolicies(t *testing.T) {
	entry := func(e string) string {
		return "egress_policies:\n  metadata:\n    allow: ['" + e + "']\n"
	}
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"missing port", entry("api.ecosyste.ms"), "host:port"},
		{"scheme", entry("https://api.ecosyste.ms:443"), "without a scheme"},
		{"path", entry("api.ecosyste.ms:443/x"), "without a scheme"},
		{"userinfo", entry("user@api.ecosyste.ms:443"), "without a scheme"},
		{"ipv4", entry("10.0.0.1:443"), "IP"},
		{"ipv4 shorthand", entry("127.1:443"), "IP"},
		{"ipv6", entry("[::1]:443"), "host:port"},
		{"bare ipv6", entry("::1:443"), "host:port"},
		{"localhost", entry("localhost:443"), "local or host"},
		{"localhost suffix", entry("app.localhost:443"), "local or host"},
		{"host gateway", entry("Host.Docker.Internal:8080"), "local or host"},
		{"wildcard covering host gateway", entry("*.docker.internal:443"), "local or host"},
		{"wildcard internal", entry("*.internal:443"), "local or host"},
		{"wildcard localhost", entry("*.localhost:443"), "local or host"},
		{"port zero", entry("api.ecosyste.ms:0"), "invalid port"},
		{"port range", entry("api.ecosyste.ms:70000"), "invalid port"},
		{"port text", entry("api.ecosyste.ms:https"), "invalid port"},
		{"bad host", entry("bad_host.example.com:443"), "DNS hostname"},
		{"empty skill", "egress_policies:\n  '':\n    allow: ['a.example.com:443']\n", "skill name"},
		{"empty allow", "egress_policies:\n  metadata:\n    allow: []\n", "at least one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want text %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "egress_policies.") && tc.name != "empty skill" {
				t.Errorf("error %q lacks the egress_policies.<skill>.allow prefix", err)
			}
		})
	}
}

func TestLoad_parsesScanEgressPolicies(t *testing.T) {
	c, err := Load(write(t, `
scan_egress_policies:
  registries:
    allow:
      - registry.npmjs.org:443
      - "*.pythonhosted.org:443"
`))
	if err != nil {
		t.Fatal(err)
	}
	got := c.ScanEgressPolicies["registries"].Allow
	if len(got) != 2 || got[0] != "registry.npmjs.org:443" {
		t.Errorf("scan_egress_policies.registries.allow = %v", got)
	}
}

func TestLoad_rejectsInvalidScanEgressPolicies(t *testing.T) {
	policy := func(name, e string) string {
		return "scan_egress_policies:\n  " + name + ":\n    allow: ['" + e + "']\n"
	}
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"empty allow", "scan_egress_policies:\n  net:\n    allow: []\n", "at least one"},
		{"uppercase name", policy("Net", "a.example.com:443"), "policy name"},
		{"space in name", policy("'my net'", "a.example.com:443"), "policy name"},
		{"empty name", policy("''", "a.example.com:443"), "policy name"},
		{"name too long", policy(strings.Repeat("a", 65), "a.example.com:443"), "policy name"},
		{"ip literal", policy("net", "10.0.0.1:443"), "IP"},
		{"missing port", policy("net", "a.example.com"), "host:port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want text %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "scan_egress_policies") {
				t.Errorf("error %q lacks the scan_egress_policies key", err)
			}
		})
	}
}

func TestLoad_parsesCandidateExperiments(t *testing.T) {
	prompt := filepath.Join(t.TempDir(), "prompt.md")
	c, err := Load(write(t, `
candidate_experiments:
  opus-trial:
    skill: security-deep-dive
    sample_one_in: 10
    model: claude-opus-4-1
    effort: high
    max_cost_usd: 2.5
    prompt_file: '`+prompt+`'
`))
	if err != nil {
		t.Fatal(err)
	}
	want := CandidateExperiment{Skill: "security-deep-dive", SampleOneIn: 10, Model: "claude-opus-4-1", Effort: "high", MaxCostUSD: 2.5, PromptFile: prompt}
	if got := c.CandidateExperiments["opus-trial"]; got != want {
		t.Errorf("candidate_experiments.opus-trial = %+v, want %+v", got, want)
	}
}

func TestLoad_rejectsInvalidCandidateExperiments(t *testing.T) {
	entry := func(name, body string) string {
		return "candidate_experiments:\n  " + name + ":\n    skill: security-deep-dive\n" + body
	}
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"bad name", entry("Trial", "    sample_one_in: 1\n    model: m\n"), "candidate_experiments: experiment name"},
		{"missing skill", "candidate_experiments:\n  trial:\n    sample_one_in: 1\n    model: m\n", "candidate_experiments.trial.skill"},
		{"missing sample_one_in", entry("trial", "    model: m\n"), "candidate_experiments.trial.sample_one_in"},
		{"zero sample_one_in", entry("trial", "    sample_one_in: 0\n    model: m\n"), "candidate_experiments.trial.sample_one_in"},
		{"unknown effort", entry("trial", "    sample_one_in: 1\n    effort: superhigh\n"), "candidate_experiments.trial.effort"},
		{"nan max_cost_usd", entry("trial", "    sample_one_in: 1\n    model: m\n    max_cost_usd: .nan\n"), "candidate_experiments.trial.max_cost_usd"},
		{"infinite max_cost_usd", entry("trial", "    sample_one_in: 1\n    model: m\n    max_cost_usd: .inf\n"), "candidate_experiments.trial.max_cost_usd"},
		{"negative max_cost_usd", entry("trial", "    sample_one_in: 1\n    model: m\n    max_cost_usd: -1\n"), "candidate_experiments.trial.max_cost_usd"},
		{"relative prompt_file", entry("trial", "    sample_one_in: 1\n    prompt_file: prompt.md\n"), "candidate_experiments.trial.prompt_file"},
		{"nothing varied", entry("trial", "    sample_one_in: 1\n"), "candidate_experiments.trial.model"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want text %q", err, tc.want)
			}
		})
	}
}

func TestValidateOSSScannerRegistry(t *testing.T) {
	for _, s := range []string{"", "https://github.com/anthropics/oss-scanner"} {
		if err := ValidateOSSScannerRegistry(s); err != nil {
			t.Errorf("ValidateOSSScannerRegistry(%q) = %v, want nil", s, err)
		}
	}
	for _, s := range []string{"http://github.com/x/y", "https://", "https://user:pw@github.com/x/y", "/local/path", "git@github.com:x/y.git"} {
		if err := ValidateOSSScannerRegistry(s); err == nil {
			t.Errorf("ValidateOSSScannerRegistry(%q) = nil, want error", s)
		}
	}
}

func TestLoad_rejectsInvalidOSSScannerRegistry(t *testing.T) {
	path := write(t, "oss_scanner_registry: http://example.com/x\n")
	if _, err := Load(path); err == nil {
		t.Error("expected error for non-https registry")
	}
}
