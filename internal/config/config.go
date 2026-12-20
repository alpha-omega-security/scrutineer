// Package config loads scrutineer's YAML config file. The config is
// opt-in: without a config file, every value falls back to its compile-
// time default (see the flag definitions in cmd/scrutineer/main.go).
// Config overrides those defaults; command-line flags still win when set.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/git-pkgs/clone"
	"go.yaml.in/yaml/v4"

	"scrutineer/internal/akrites"
	"scrutineer/internal/egressgrant"
	"scrutineer/internal/vince"
)

// DefaultPath is the path scrutineer checks for when -config is not set.
// Keeping it alongside the binary makes "drop a config next to it" work.
const DefaultPath = "./scrutineer.yaml"

// Config mirrors the supported YAML keys. Every field is optional; missing
// fields leave the corresponding flag at its built-in default.
type Config struct {
	Addr string `yaml:"addr"`
	// AllowedHosts are hostnames and IP literals the web server accepts in
	// the Host header alongside the loopback set, for a reverse proxy that
	// forwards its own name. Config-file-only.
	AllowedHosts []string `yaml:"allowed_hosts"`
	Data         string   `yaml:"data"`
	Effort       string   `yaml:"effort"`
	DefaultModel string   `yaml:"default_model"`
	Models       []Model  `yaml:"models"`
	Skills       []string `yaml:"skills"`
	SkillsRepo   string   `yaml:"skills_repo"`
	// SkillsRepoToken authenticates an HTTPS skills repository without putting
	// the credential in the repository URL or Git's command-line arguments.
	// It is config-file-only because a CLI flag would expose it through argv.
	SkillsRepoToken string `yaml:"skills_repo_token"`
	// Backend selects the agent CLI the container runner execs:
	// "claude" (default), "codex", "opencode", "copilot" or "antigravity".
	// Empty leaves the built-in default (claude). Non-claude backends require the
	// containerised runner: --no-container with a non-claude backend
	// is rejected at startup. Validated against worker.HarnessByName
	// so the set of accepted values stays in one place.
	Backend string `yaml:"backend"`
	// Codex holds settings specific to the Codex backend. AuthFile points at a
	// host-side ChatGPT account credential created by `codex login`; it is
	// config-file-only because credential paths should not be exposed through
	// process arguments.
	Codex Codex `yaml:"codex"`
	// Opencode holds provider-specific runner settings. The map key is the
	// provider prefix from an OpenCode model id (for example, "groq" in
	// "groq/llama-3.3-70b-versatile"). It is config-file-only because it can
	// name credential environment variables and host paths.
	Opencode Opencode `yaml:"opencode"`
	// NoContainer disables the containerised runner so claude runs directly on
	// the host (no isolation). NoDocker is the pre-rename alias, still honoured
	// so existing configs keep working; no_container wins when both are set
	// (coalesced in Load).
	NoContainer *bool `yaml:"no_container"`
	NoDocker    *bool `yaml:"no_docker"`
	// HostSkills names skills that run claude directly on the host (no
	// isolation) while every other skill keeps the containerised runner.
	// Config-file-only. Refused with --hardened and with non-claude backends,
	// like no_container.
	HostSkills []string `yaml:"host_skills"`
	// Runtime selects the container engine: "docker" (default), "podman", or
	// "apple" (Apple's container runtime, experimental). Empty leaves the
	// built-in default (docker). Rootless podman is detected automatically and gets
	// --userns=keep-id so bind-mount output stays host-owned. There is no
	// auto-detection: a non-docker host must set this (or pass --runtime)
	// explicitly.
	Runtime string `yaml:"runtime"`
	// SELinux controls bind-mount relabeling for the container runner: "auto"
	// (default/empty -- relabel only when SELinux is detected on the host), "on"
	// (always), or "off" (never). On an SELinux-enabled host the runner must
	// relabel its bind mounts (":z") or the container cannot read the clone or
	// write its output. Non-SELinux hosts are unaffected. See docs/podman.md.
	SELinux string `yaml:"selinux"`
	// Hardened enforces the strictest sandbox mode: a container runtime is
	// required (no --no-container fallback), egress is restricted to the
	// harness's model API plus the runtime's host endpoint, the container rootfs is
	// read-only, and the runner attaches to an internal network whose only route
	// out is scrutineer's allowlisting proxy. egress_allow is ignored under
	// hardened mode; the operator must drop hardened to widen it.
	Hardened *bool `yaml:"hardened"`
	// HardenedRuntimeOnly applies the non-network half of hardened mode
	// (read-only rootfs + no-new-privileges + the 2 GiB post-clone workspace cap)
	// without the per-scan --internal network. It is the fallback when the
	// verified sidecar path is unavailable. See docs/podman.md.
	HardenedRuntimeOnly *bool `yaml:"hardened_runtime_only"`
	// HardenedRootlessRuntime is the deprecated alias for HardenedRuntimeOnly.
	HardenedRootlessRuntime *bool  `yaml:"hardened_rootless_runtime"`
	RunnerImage             string `yaml:"runner_image"`
	// ProfilesDir is a pointer so an omitted value keeps the built-in default
	// while an explicit empty string disables per-ecosystem runner profiles.
	ProfilesDir *string `yaml:"profiles_dir"`
	// EgressAllow extends the container runner's egress proxy allowlist with
	// extra hostnames. Entries are appended to worker.DefaultEgressAllow,
	// not replacing it. "*.example.com" matches subdomains.
	EgressAllow []string `yaml:"egress_allow"`
	// See docs/package-repositories.md.
	PackageRepositories PackageRepositories `yaml:"package_repositories"`
	// EgressPolicies grants extra egress to named skills only, keyed by skill
	// name. Each allow entry is "host:port" and the port is mandatory: the
	// granted host is reachable on that port alone. Grants need --hardened so
	// the per-scan --internal network makes the proxy the only way out. Only
	// this file can grant egress; nothing a scan or a skill file says can.
	EgressPolicies map[string]EgressPolicy `yaml:"egress_policies"`
	// ScanEgressPolicies are named egress policies the operator can attach to
	// one scan from the repository page. Like EgressPolicies they are
	// config-file-only and need --hardened. The name is what a scan records.
	ScanEgressPolicies map[string]EgressPolicy `yaml:"scan_egress_policies"`
	// CandidateExperiments trial a model, effort or prompt against sampled
	// production scans of one skill. Config-file-only: nothing a scan, a skill
	// file or the UI says can create, select or change one.
	CandidateExperiments map[string]CandidateExperiment `yaml:"candidate_experiments"`
	// Concurrency controls how many scans the worker runs in parallel.
	// 0 or negative leaves the built-in default (see queue.DefaultWorkerConcurrency).
	Concurrency int `yaml:"concurrency"`
	// Clone selects the clone-depth strategy: "shallow" (default, --depth 1)
	// or "full" (no depth limit). Empty means use the built-in default.
	Clone string `yaml:"clone"`
	// SubmoduleCredentialURLs lists https URL prefixes whose submodules are
	// fetched with the host's git credential helper.
	SubmoduleCredentialURLs []string `yaml:"submodule_credential_urls"`
	// ScanTimeout is the wall-clock limit for a single scan, as a Go
	// duration string ("30m", "1h"). Empty leaves the built-in default.
	ScanTimeout string `yaml:"scan_timeout"`
	// BackendPreflightTTL enables cached live backend probes when positive.
	BackendPreflightTTL string `yaml:"backend_preflight_ttl"`
	// MaxTurns is passed as --max-turns to claude-code. 0 means no limit.
	MaxTurns int `yaml:"max_turns"`
	// MaxAgentAPIOpenScansPerRepository caps queued or running scans per
	// repository before a scan-token enqueue is refused with 429.
	// 0 or negative leaves the built-in default (see web.DefaultMaxAgentAPIOpenScansPerRepository).
	MaxAgentAPIOpenScansPerRepository int `yaml:"max_agent_api_open_scans_per_repository"`
	// ModelBaseURL overrides the default model API endpoint for the
	// active backend. When set, the hostname is automatically added to
	// the egress allowlist. Each harness applies it its own way (claude:
	// ANTHROPIC_BASE_URL env; codex: -c openai_base_url=...). For
	// compatibility, only the claude backend also falls back to the
	// ANTHROPIC_BASE_URL environment variable when this is unset.
	ModelBaseURL string `yaml:"model_base_url"`
	// ModelProxy keeps ANTHROPIC_API_KEY on the host: container scans get a
	// per-scan token for a host-side Anthropic API proxy instead. Claude
	// backend with API-key auth only. See docs/model-proxy.md.
	ModelProxy *bool `yaml:"model_proxy"`
	// LegacyAnthropicBaseURL is the former name of ModelBaseURL, kept so
	// existing configs keep working. Load merges it into ModelBaseURL
	// when that is unset; remove after one release.
	LegacyAnthropicBaseURL string `yaml:"anthropic_base_url"`
	// Theme selects the colour scheme: "claude" (default), "ocean-breeze",
	// "catppuccin", "sunset-horizon", "midnight-bloom", or "northern-lights".
	Theme string `yaml:"theme"`
	// ForkOrg is the GitHub organisation the fork skill stages scanned
	// repositories into as private repos and files finding issues against.
	// Empty disables the fork skill (it will refuse to run without a target
	// org).
	ForkOrg string `yaml:"fork_org"`
	// MetadataDir is the path inside a staging repo where scrutineer keeps
	// its per-project metadata (repo-level metadata.yaml plus one directory
	// per finding). Empty defaults to `.scrutineer/`. Operators with a
	// different consortium-flavoured convention can override it (e.g.
	// `.ossprey/`), which keeps the rest of the codebase neutral.
	MetadataDir string `yaml:"metadata_dir"`
	// SchemaStrict makes a skill report that fails JSON-schema validation
	// fail the scan. When false (the default) the validator output is
	// emitted to the scan log and the kind-specific parser still runs.
	// Intended as a development aid while iterating on a skill.
	SchemaStrict *bool `yaml:"schema_strict"`
	// DowngradeOnOverage falls the model tier back from max/high to the mid tier
	// for newly enqueued scans while the Claude subscription is past its included
	// quota (on overage), restoring it when the window resets. Only a
	// subscription token reports overage. Off by default; the switch is logged
	// and shown on the jobs page and /usage.
	DowngradeOnOverage *bool `yaml:"downgrade_on_overage"`
	// PauseOnOverage stops model work instead of allowing paid subscription overage.
	PauseOnOverage *bool `yaml:"pause_on_overage"`
	// RecipientsFile is a flat text file of public keys (one per line,
	// age X25519 or SSH) used to encrypt format=bundle exports. Empty
	// disables encrypted export.
	RecipientsFile string `yaml:"recipients_file"`
	// IdentityFile is an age identity file or SSH private key used to
	// decrypt encrypted imports and encrypted federation members feeds.
	// Can be combined with IdentityPlugins; decryption is disabled only
	// when both are empty.
	IdentityFile string `yaml:"identity_file"`
	// IdentityPlugins names data-less age identity plugins (the age -j
	// contract) used to decrypt encrypted imports and encrypted federation
	// members feeds through the age plugin protocol. Can be combined with
	// IdentityFile; decryption is disabled only when both are empty.
	IdentityPlugins []string `yaml:"identity_plugins"`
	// AutoRejectMissedCount is the threshold of consecutive missed rescans at
	// which an open finding is automatically transitioned to 'rejected'.
	// 0 (the default) means this feature is disabled.
	AutoRejectMissedCount int `yaml:"auto_reject_missed_count"`
	// EcosystemsEnrichment gates every ecosyste.ms lookup scrutineer's own
	// process makes: the per-repository cache the worker refreshes before a
	// scan, the eager warm on repo add, and the PURL to repository resolution
	// behind SBOM and dependency import. It leaves the container egress
	// allowlist alone, since the bundled metadata / packages / advisories
	// skills fetch ecosyste.ms themselves and replace the repository's whole
	// row set from the result, so denying them the domain would let an empty
	// answer wipe rows already recorded. Nil (the default) leaves enrichment on.
	EcosystemsEnrichment *bool `yaml:"ecosystems_enrichment"`
	// OSSScanner gates the Anthropic OSS Scanner registry lookup for the
	// skills that stage maintainer files. Nil (the default) leaves it on.
	OSSScanner *bool `yaml:"oss_scanner"`
	// OSSScannerRegistry overrides the registry git URL. Empty uses
	// ossscanner.DefaultRegistryURL.
	OSSScannerRegistry string `yaml:"oss_scanner_registry"`
	// OSSScannerBuild builds the maintainer Dockerfile a verify scan stages,
	// in rootless BuildKit on an isolated network with public internet access
	// through the egress proxy. Nil or false (the default) leaves the
	// Dockerfile as build guidance only.
	OSSScannerBuild *bool `yaml:"oss_scanner_build"`
	// Database selects the persistence backend. When omitted, scrutineer
	// keeps an embedded SQLite database file inside the data directory (the
	// historical behaviour). Set driver: postgres with a dsn to point at an
	// external PostgreSQL server instead.
	Database DatabaseConfig `yaml:"database"`
	// FederationSalt is the secret shared out of band between federation
	// members and mixed into interchange finding hashes, so members derive
	// matching hashes without publishing anything enumerable by outsiders.
	// Empty disables federation: POST /claim-check answers 404. On purpose
	// it has no CLI flag: a secret in argv leaks via ps and shell history.
	FederationSalt string `yaml:"federation_salt"`
	// FederationContact is how peers reach this instance's operator to
	// coordinate on a shared finding; returned by POST /claim-check on a
	// hash match. Required when FederationSalt is set: startup refuses a
	// salt without a contact.
	FederationContact string `yaml:"federation_contact"`
	// SubprojectScope selects how a subproject-scoped scan stages its
	// workspace: "hard" (default when empty) copies only the sub-folder into
	// the scan workspace so the agent, its build, and its findings are
	// confined to that sub-package; "soft" stages the whole clone and treats
	// the sub-path as an advisory focus hint (the pre-monorepo behaviour). A
	// hard-scoped scan whose isolated dependency resolution fails falls back
	// to a whole-tree (soft) stage for that run. Per-scan overrides ride on
	// Scan.ScopeMode. Validated by ValidateSubprojectScope.
	SubprojectScope string `yaml:"subproject_scope"`
	// MonorepoAttribution turns on per-subproject attribution of registry
	// data: published packages, advisories, maintainers, and the disclosure
	// channel are linked to the sub-package they belong to (matched by
	// manifest name) instead of rolling up flat under the repository. A
	// pointer so an omitted key keeps the built-in default (on); set false to
	// keep the pre-monorepo repo-wide behaviour.
	MonorepoAttribution *bool `yaml:"monorepo_attribution"`
	// VINCE configures the native CERT/CC vulnerability-report submission
	// action. The API key is config-file only so it does not leak through
	// process arguments.
	VINCE   vince.Config   `yaml:"vince"`
	Akrites akrites.Config `yaml:"akrites"`
	// FederationPublicFeed is the git remote the public interchange feed is
	// pushed to: opt-outs, disclosure routes and clean certificates, in the
	// clear, for anyone to clone. Empty disables the public export.
	FederationPublicFeed string `yaml:"federation_public_feed"`
	// FederationMembersFeed is the git remote the members-only feed is
	// pushed to: the non-clean certificates, each naming a repository whose
	// advertised fix does not hold, age-encrypted to recipients_file.
	// Empty disables the members export; a value without recipients_file is
	// refused at startup rather than pushing those records in the clear.
	FederationMembersFeed string `yaml:"federation_members_feed"`
	// FederationImportFeeds are peer feed git remotes cloned read-only and
	// ingested by the import job.
	FederationImportFeeds []string `yaml:"federation_import_feeds"`
	// FederationPeers are peer base URLs asked over POST /claim-check
	// before this instance reports a finding. Requires FederationSalt:
	// without the shared salt the hash sent to a peer cannot match theirs.
	FederationPeers []string `yaml:"federation_peers"`
}

// Codex groups settings that apply only to the Codex backend.
type Codex struct {
	AuthFile string `yaml:"auth_file"`
	// CyberAccessProgram selects the Responses API access_programs.cyber
	// value (standard, daybreak_blue, daybreak_red) via codex exec
	// --cyber-access-program. Empty leaves Codex's server default.
	CyberAccessProgram string `yaml:"cyber_access_program"`
}

// Opencode groups settings that apply only to the OpenCode backend.
type Opencode struct {
	Providers map[string]OpencodeProvider `yaml:"providers"`
}

// OpencodeProvider describes what one OpenCode provider needs in addition to
// the stock harness. RunnerImage is optional: built-in providers keep the
// global runner, while plugin or binary-backed providers can select a derived
// image. APIKeyEnv names a host environment variable whose value is converted
// to a provider-only OPENCODE_AUTH_CONTENT document. PassEnv is for providers
// that require their native multi-variable credential chain instead.
type OpencodeProvider struct {
	RunnerImage      string            `yaml:"runner_image"`
	ConfigFile       string            `yaml:"config_file"`
	APIKeyEnv        string            `yaml:"api_key_env"`
	AuthMetadata     map[string]string `yaml:"auth_metadata"`
	PassEnv          []string          `yaml:"pass_env"`
	RequiredBinaries []string          `yaml:"required_binaries"`
	EgressAllow      []string          `yaml:"egress_allow"`
	// HostPort is a TCP port on the host machine's loopback the scan
	// container may reach through the egress proxy at
	// host.docker.internal:<port>. Use it for a host-local model server
	// (Ollama, LM Studio, llama.cpp) instead of egress_allow. A provider
	// with only host_port needs no egress_allow entry.
	HostPort int `yaml:"host_port"`
	// StateDir is a provider-specific host directory mounted as OpenCode's
	// XDG data directory. It keeps rotating OAuth credentials between scans
	// without exposing another provider's auth.json.
	StateDir string `yaml:"state_dir"`
}

// EgressPolicy is the extra egress one skill is granted. Allow entries are
// "host:port" where host is a DNS hostname or "*.domain" and port is 1..65535.
type EgressPolicy struct {
	Allow []string `yaml:"allow"`
}

// CandidateExperiment is one candidate_experiments entry. There is no backend,
// profile, egress or permission key: the backend is process-wide and egress is
// copied from the baseline scan.
type CandidateExperiment struct {
	Skill       string  `yaml:"skill"`
	SampleOneIn int     `yaml:"sample_one_in"`
	Model       string  `yaml:"model"`
	Effort      string  `yaml:"effort"`
	MaxCostUSD  float64 `yaml:"max_cost_usd"`
	PromptFile  string  `yaml:"prompt_file"`
}

const maxTCPPort = 65535

var (
	scanEgressPolicyName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	opencodeProviderID   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	environmentName      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	binaryName           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	allowedHostName      = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// validateAllowedHosts accepts exact hostnames and IP literals. A CIDR, a
// wildcard or a port can never equal the port-stripped Host it is compared
// with, so it is refused instead of silently matching nothing.
func validateAllowedHosts(hosts []string) error {
	for _, h := range hosts {
		if net.ParseIP(h) == nil && !allowedHostName.MatchString(h) {
			return fmt.Errorf("allowed_hosts: %q is not a hostname or IP literal", h)
		}
	}
	return nil
}

var reservedOpencodePassEnv = map[string]bool{
	"ALL_PROXY":                     true,
	"all_proxy":                     true,
	"HOME":                          true,
	"HTTP_PROXY":                    true,
	"http_proxy":                    true,
	"HTTPS_PROXY":                   true,
	"https_proxy":                   true,
	"NO_PROXY":                      true,
	"no_proxy":                      true,
	"OPENCODE_AUTH_CONTENT":         true,
	"OPENCODE_CONFIG_CONTENT":       true,
	"OPENCODE_CONFIG_DIR":           true,
	"OPENCODE_DB":                   true,
	"OPENCODE_DISABLE_AUTOUPDATE":   true,
	"OPENCODE_DISABLE_MODELS_FETCH": true,
	"OPENCODE_DISABLE_SHARE":        true,
	"OPENCODE_LOG_LEVEL":            true,
	"OPENCODE_PRINT_LOGS":           true,
	// worker.OpencodeAPIKeyVar, which carries the api_key_env credential.
	"SCRUTINEER_OPENCODE_API_KEY": true,
	"XDG_DATA_HOME":               true,
}

// ValidateOpencode checks the provider map before any scan can use it. The
// fields are later copied into container arguments, so provider ids and env
// names stay within the formats their consumers accept and network/state
// variables owned by the sandbox cannot be overridden through pass_env.
func ValidateOpencode(c Opencode) error {
	for id, provider := range c.Providers {
		if err := validateOpencodeProvider(id, provider); err != nil {
			return err
		}
	}
	return nil
}

func validateOpencodeProvider(id string, provider OpencodeProvider) error {
	if !opencodeProviderID.MatchString(id) {
		return fmt.Errorf("opencode.providers: invalid provider id %q", id)
	}
	if provider.APIKeyEnv != "" && !environmentName.MatchString(provider.APIKeyEnv) {
		return fmt.Errorf("opencode.providers.%s.api_key_env: invalid environment variable %q", id, provider.APIKeyEnv)
	}
	if provider.StateDir != "" && provider.APIKeyEnv != "" {
		return fmt.Errorf("opencode.providers.%s: state_dir and api_key_env cannot be combined", id)
	}
	if len(provider.AuthMetadata) > 0 && provider.APIKeyEnv == "" {
		return fmt.Errorf("opencode.providers.%s.auth_metadata requires api_key_env", id)
	}
	if err := validateOpencodePassEnv(id, provider.PassEnv); err != nil {
		return err
	}
	if err := validateOpencodeBinaries(id, provider.RequiredBinaries); err != nil {
		return err
	}
	if provider.HostPort < 0 || provider.HostPort > maxTCPPort {
		return fmt.Errorf("opencode.providers.%s.host_port: %d is out of range", id, provider.HostPort)
	}
	if len(provider.EgressAllow) == 0 && provider.HostPort == 0 {
		return fmt.Errorf("opencode.providers.%s: egress_allow or host_port is required", id)
	}
	for _, host := range provider.EgressAllow {
		if strings.TrimSpace(host) != host || host == "" || strings.Contains(host, "://") || strings.ContainsAny(host, "/:") {
			return fmt.Errorf("opencode.providers.%s.egress_allow: %q must be a hostname without a scheme, path, or port", id, host)
		}
	}
	return nil
}

// ValidateEgressPolicies checks every per-skill grant before any scan can use
// it. Entries must name a DNS host and an explicit port so a grant can never
// widen to IP literals or to the host services the sandbox keeps private.
func ValidateEgressPolicies(policies map[string]EgressPolicy) error {
	return validateEgressPolicySet("egress_policies", "skill", policies, nil)
}

// ValidateScanEgressPolicies applies the same grant rules to the named
// per-scan policies. Their names also appear in form values and logs, so they
// are restricted to a short lowercase token.
func ValidateScanEgressPolicies(policies map[string]EgressPolicy) error {
	return validateEgressPolicySet("scan_egress_policies", "policy", policies, func(name string) error {
		if !scanEgressPolicyName.MatchString(name) {
			return fmt.Errorf("scan_egress_policies: policy name %q must be 1 to 64 lowercase letters, digits, '.', '_' or '-' and start with a letter or digit", name)
		}
		return nil
	})
}

// ValidateCandidateExperiments checks the shape of each entry. Whether the
// skill and model exist is checked at startup, once skills are loaded.
func ValidateCandidateExperiments(experiments map[string]CandidateExperiment) error {
	for name, e := range experiments {
		if !scanEgressPolicyName.MatchString(name) {
			return fmt.Errorf("candidate_experiments: experiment name %q must be 1 to 64 lowercase letters, digits, '.', '_' or '-' and start with a letter or digit", name)
		}
		if e.Skill == "" {
			return fmt.Errorf("candidate_experiments.%s.skill: required", name)
		}
		if e.SampleOneIn < 1 {
			return fmt.Errorf("candidate_experiments.%s.sample_one_in: must be at least 1, got %d", name, e.SampleOneIn)
		}
		if err := ValidateEffort(e.Effort); err != nil {
			return fmt.Errorf("candidate_experiments.%s.%w", name, err)
		}
		if math.IsNaN(e.MaxCostUSD) || math.IsInf(e.MaxCostUSD, 0) || e.MaxCostUSD < 0 {
			return fmt.Errorf("candidate_experiments.%s.max_cost_usd: must be a finite non-negative number, got %v", name, e.MaxCostUSD)
		}
		if e.PromptFile != "" && !filepath.IsAbs(e.PromptFile) {
			return fmt.Errorf("candidate_experiments.%s.prompt_file: %q must be an absolute path", name, e.PromptFile)
		}
		if e.Model == "" && e.Effort == "" && e.PromptFile == "" {
			return fmt.Errorf("candidate_experiments.%s.model: at least one of model, effort or prompt_file must be set", name)
		}
	}
	return nil
}

func validateEgressPolicySet(key, noun string, policies map[string]EgressPolicy, checkName func(string) error) error {
	for name, policy := range policies {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("%s: %s name must not be empty", key, noun)
		}
		if checkName != nil {
			if err := checkName(name); err != nil {
				return err
			}
		}
		if len(policy.Allow) == 0 {
			return fmt.Errorf("%s.%s.allow: at least one host:port entry is required", key, name)
		}
		if _, err := egressgrant.Parse(policy.Allow); err != nil {
			return fmt.Errorf("%s.%s.allow: %w", key, name, err)
		}
	}
	return nil
}

func validateOpencodePassEnv(id string, names []string) error {
	seen := map[string]bool{}
	for _, name := range names {
		if !environmentName.MatchString(name) {
			return fmt.Errorf("opencode.providers.%s.pass_env: invalid environment variable %q", id, name)
		}
		if reservedOpencodePassEnv[name] {
			return fmt.Errorf("opencode.providers.%s.pass_env: %s is managed by scrutineer", id, name)
		}
		if seen[name] {
			return fmt.Errorf("opencode.providers.%s.pass_env: duplicate environment variable %q", id, name)
		}
		seen[name] = true
	}
	return nil
}

func validateOpencodeBinaries(id string, names []string) error {
	seen := map[string]bool{}
	for _, name := range names {
		if !binaryName.MatchString(name) {
			return fmt.Errorf("opencode.providers.%s.required_binaries: invalid executable name %q", id, name)
		}
		if seen[name] {
			return fmt.Errorf("opencode.providers.%s.required_binaries: duplicate executable name %q", id, name)
		}
		seen[name] = true
	}
	return nil
}

// ParseBackendPreflightTTL permits zero (disabled) or a positive cache lifetime.
func ParseBackendPreflightTTL(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("backend_preflight_ttl: %w", err)
	}
	if d < 0 {
		return 0, fmt.Errorf("backend_preflight_ttl must not be negative")
	}
	return d, nil
}

// DatabaseConfig selects and locates the database backend. Driver is
// "sqlite" (default when empty) or "postgres". DSN is required for
// postgres (a libpq/pgx connection string or URL, e.g.
// "postgres://user:pass@host:5432/scrutineer?sslmode=disable"); for sqlite
// it is ignored and the file lives under the data directory as before.
type DatabaseConfig struct {
	Driver string `yaml:"driver"`
	DSN    string `yaml:"dsn"`
}

// ParseScanTimeout validates and parses a scan_timeout string. Empty
// returns 0 (caller keeps its default); anything else must be positive.
func ParseScanTimeout(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("scan_timeout: %w", err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("scan_timeout: must be positive, got %q", s)
	}
	return d, nil
}

// ValidateClone returns an error when s is neither empty, "shallow", nor
// "full". Exposed so the CLI flag can use the same rule as the YAML field.
func ValidateClone(s string) error {
	switch s {
	case "", "shallow", "full":
		return nil
	default:
		return fmt.Errorf("clone: must be \"shallow\" or \"full\", got %q", s)
	}
}

// ValidateDatabase checks the database block. The driver must be empty,
// "sqlite", or "postgres", and postgres requires a dsn (sqlite derives its
// path from the data directory). Exposed so callers can validate the same
// rule the loader applies.
func ValidateDatabase(d DatabaseConfig) error {
	switch d.Driver {
	case "", "sqlite":
		return nil
	case "postgres":
		if d.DSN == "" {
			return errors.New("database: driver \"postgres\" requires a dsn")
		}
		return nil
	default:
		return fmt.Errorf("database: driver must be \"sqlite\" or \"postgres\", got %q", d.Driver)
	}
}

// ValidateRuntime returns an error when s is neither empty, "docker", "podman",
// nor "apple". Exposed so the CLI flag can use the same rule as the YAML
// field.
func ValidateRuntime(s string) error {
	switch s {
	case "", "docker", "podman", "apple":
		return nil
	default:
		return fmt.Errorf("runtime: must be \"docker\", \"podman\", or \"apple\", got %q", s)
	}
}

// ValidateSELinux returns an error when s is not one of "", "auto", "on", or
// "off". Exposed so the CLI flag can use the same rule as the YAML field.
func ValidateSELinux(s string) error {
	switch s {
	case "", "auto", "on", "off":
		return nil
	default:
		return fmt.Errorf("selinux: must be \"auto\", \"on\", or \"off\", got %q", s)
	}
}

// ValidateSubprojectScope returns an error when s is neither empty, "hard",
// nor "soft". Exposed so the CLI flag can use the same rule as the YAML field.
func ValidateSubprojectScope(s string) error {
	switch s {
	case "", "hard", "soft":
		return nil
	default:
		return fmt.Errorf("subproject_scope: must be \"hard\" or \"soft\", got %q", s)
	}
}

// Model is a display-name plus the model id it resolves to. The shape
// matches web.Model so main.go can pipe one into the other without the
// two packages depending on each other. Tier optionally tags the entry
// as the default for one of the mid/high/max model tiers so operators
// with a non-Anthropic model list get sensible tier defaults without
// setting each one in /settings.
type Model struct {
	Name string `yaml:"name"`
	ID   string `yaml:"id"`
	Tier string `yaml:"tier"`
}

// Themes lists every valid theme name.
var Themes = []string{"claude", "ocean-breeze", "catppuccin", "sunset-horizon", "midnight-bloom", "northern-lights"}

// ValidateTheme returns an error when s is not a known theme name.
// Empty is valid (caller keeps the default).
func ValidateTheme(s string) error {
	if s == "" || slices.Contains(Themes, s) {
		return nil
	}
	return fmt.Errorf("theme: unknown %q", s)
}

// ValidateOSSScannerRegistry returns an error when s is set but is not an
// absolute https URL with a host and no userinfo. Empty is valid.
func ValidateOSSScannerRegistry(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("oss_scanner_registry: %q must be an https URL with a host and no credentials", s)
	}
	return nil
}

// Efforts lists every valid effort level, fastest first. These are the only
// values `claude --effort` accepts. Mirror of web.Efforts (which owns the
// display labels); a cross-check test in the web package guards against drift.
var Efforts = []string{"low", "medium", "high", "xhigh", "max"}

// ValidateEffort returns an error when s is not a known effort level. Empty
// is valid (caller keeps the default). Exposed so the CLI flag can use the
// same rule as the YAML field.
func ValidateEffort(s string) error {
	if s == "" || slices.Contains(Efforts, s) {
		return nil
	}
	return fmt.Errorf("effort: unknown %q", s)
}

// Load reads a YAML config from path. Returns (nil, nil) when the file
// does not exist and the caller passed "" or DefaultPath — making config
// fully opt-in. Explicit paths that don't exist are an error.
//
//nolint:gocognit // flat: one guarded validation per config key
func Load(path string) (*Config, error) {
	explicit := path != "" && path != DefaultPath
	if path == "" {
		path = DefaultPath
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !explicit {
			return nil, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	// no_container is the canonical key; no_docker is the retained alias.
	// Fold the alias into NoContainer so the rest of the code reads one field.
	if c.NoContainer == nil {
		c.NoContainer = c.NoDocker
	}
	// model_base_url replaced anthropic_base_url; fold the old key so
	// existing configs keep working. Remove after one release.
	if c.ModelBaseURL == "" && c.LegacyAnthropicBaseURL != "" {
		c.ModelBaseURL = c.LegacyAnthropicBaseURL
	}
	if err := validateAllowedHosts(c.AllowedHosts); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateClone(c.Clone); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := clone.ValidateSubmoduleCredentialURLs(c.SubmoduleCredentialURLs); err != nil {
		return nil, fmt.Errorf("parse config %s: submodule_credential_urls: %w", path, err)
	}
	if err := ValidateRuntime(c.Runtime); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateSELinux(c.SELinux); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if _, err := ParseScanTimeout(c.ScanTimeout); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if _, err := ParseBackendPreflightTTL(c.BackendPreflightTTL); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateTheme(c.Theme); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateOSSScannerRegistry(c.OSSScannerRegistry); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateEffort(c.Effort); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateSubprojectScope(c.SubprojectScope); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateOpencode(c.Opencode); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateEgressPolicies(c.EgressPolicies); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateScanEgressPolicies(c.ScanEgressPolicies); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidateCandidateExperiments(c.CandidateExperiments); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := ValidatePackageRepositories(c.PackageRepositories); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if c.VINCE.Enabled() {
		if _, err := c.VINCE.Endpoint(); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	if err := ValidateDatabase(c.Database); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if _, err := c.Akrites.Endpoint(); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &c, nil
}
