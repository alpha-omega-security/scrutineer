package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scrutineer/internal/coverage"
	"scrutineer/internal/skills"
)

func TestAuditSchemasReferenceSharedContracts(t *testing.T) {
	for _, tc := range []struct {
		ref, noun string
		paths     []string
	}{
		{"../_shared/audit-findings.schema.json", "contract", []string{
			"../../skills/audit-injection/schema.json",
			"../../skills/audit-exfil/schema.json",
			"../../skills/audit-authz/schema.json",
			"../../skills/audit-pii/schema.json",
			"../../skills/audit-memory/schema.json",
		}},
		// Audit modes share one report envelope (scope, inventory, negative results,
		// assumptions and design properties) so each new mode wraps it instead of
		// copying it.
		{"../_shared/audit-mode-report.schema.json", "envelope", []string{
			"../../skills/audit-package-manager/schema.json",
			"../../skills/audit-web/schema.json",
			"../../skills/audit-embedded/schema.json",
			"../../skills/audit-build-tooling/schema.json",
			"../../skills/audit-file-parser/schema.json",
			"../../skills/audit-mobile/schema.json",
			"../../skills/audit-crypto/schema.json",
		}},
	} {
		for _, path := range tc.paths {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			var wrapper map[string]any
			if err := json.Unmarshal(raw, &wrapper); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
			if got := wrapper["$ref"]; got != tc.ref {
				t.Errorf("%s $ref = %v, want %q", path, got, tc.ref)
			}
			for _, keyword := range []string{"type", "properties", "$defs"} {
				if _, ok := wrapper[keyword]; ok {
					t.Errorf("%s defines validation keyword %q instead of using the shared %s", path, keyword, tc.noun)
				}
			}
			if bundled := loadBundledSchema(t, path); strings.Contains(bundled, ".schema.json") {
				t.Errorf("%s bundled schema still references an external file", path)
			}
		}
	}
}

func loadBundledSchema(t *testing.T, schemaPath string) string {
	t.Helper()
	parsed, err := skills.ParseFile(filepath.Join(filepath.Dir(schemaPath), "SKILL.md"))
	if err != nil {
		t.Fatalf("load schema for %s: %v", schemaPath, err)
	}
	return parsed.SchemaJSON
}

// TestBundledSchemas_compileAndAcceptSamples checks that bundled schemas
// compile and accept representative reports. Some samples are external-tool
// output, so the point is catching schema mistakes rather than proving each
// upstream format's conformance.
func TestBundledSchemas_compileAndAcceptSamples(t *testing.T) {
	cases := []struct {
		schema string
		report string
	}{
		{
			"../../skills/triage/schema.json",
			`{"has_code":true,"has_packages":true,"has_embedded_native":true,
			  "brief":{"languages":["Go","C"],"package_managers":["Go Modules"],
			    "native_signals":["language:Go","language:C"]},
			  "triggered":["packages","advisories","security-deep-dive"],
			  "skipped":["semgrep"],"gated":[],"already_done":["metadata"],
			  "verify":[12,34],"release_watch":[55,56],"errors":[]}`,
		},
		{
			"../../skills/triage/schema.json",
			`{"error":"context.json missing scrutineer block"}`,
		},
		{
			"../../skills/bandit/schema.json",
			`{"findings":[{"id":"F1","title":"B608 hardcoded_sql_expressions",
			  "severity":"Medium","confidence":"low","cwe":"CWE-89",
			  "location":"app.py:9","locations":["app.py:9"],
			  "trace":"Possible SQL injection vector through string-based query construction.",
			  "rating":"Medium from bandit test B608",
			  "references":[{"url":"https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html",
			    "summary":"bandit docs: B608","tags":"docs"}]}],
			  "notes":"bandit could not read 1 file(s): bad.py (syntax error while parsing AST from file)"}`,
		},
		{
			"../../skills/betterleaks/schema.json",
			`{"findings":[{"id":"F1","title":"github-pat","severity":"High",
			  "confidence":"high","cwe":"","location":"config/token.env:4",
			  "locations":["config/token.env:4"],
			  "trace":"Detected a GitHub personal access token.",
			  "rating":"High from Betterleaks rule github-pat"}]}`,
		},
		{
			"../../skills/repo-overview/schema.json",
			`{"version":"dev","path":"/x",
			  "languages":[{"name":"Go","category":"language"}],
			  "package_managers":[{"name":"Go Modules"}],
			  "git":{"branch":"main","default_branch":"main"},
			  "resources":{"license_type":"MIT","readme":"README.md"},
			  "tools":{},"lines":{"total_files":1},"dependencies":[],
			  "stats":{"duration_ms":1.2},"unknown_future_key":42}`,
		},
		{
			"../../skills/embedded-native/schema.json",
			`{"schema_version":1,
			  "root":{"languages":[{"name":"Python"}],"tools":{"dependency_bot":[{"name":"Git Submodules"}]}},
			  "components":[{"path":"vendor/native","url":"https://github.com/example/native.git",
			    "commit":"abc123","purl":"pkg:github/example/native@abc123","initialized":true,
			    "status":"initialized","error":""}],
			  "submodules":[{"path":"/work/src/vendor/native","languages":[{"name":"C"}]}]}`,
		},
		{
			"../../skills/embedded-native/schema.json",
			`{"error":"brief not found on PATH"}`,
		},
		{
			"../../skills/repo-overview/schema.json",
			`{"error":"scan_subpath not found: pkg/x"}`,
		},
		{
			"../../skills/sbom/schema.json",
			`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
			  "metadata":{"timestamp":"2026-01-01T00:00:00Z"},
			  "components":[{"type":"library","name":"left-pad","version":"1.0.0",
			    "purl":"pkg:npm/left-pad@1.0.0","bom-ref":"a"}],
			  "dependencies":[]}`,
		},
		{
			"../../skills/sbom/schema.json",
			`{"error":"git-pkgs: exit 1"}`,
		},
		{
			"../../skills/dependencies/schema.json",
			depEnvelope(`[]`, ""),
		},
		{
			"../../skills/dependencies/schema.json",
			depEnvelope(`[{"name":"x","ecosystem":"npm","type":"runtime"}]`, cdxEnvelopeFixture),
		},
		{
			"../../skills/dependencies/schema.json",
			`{"schema_version":1,"analyses":{
				"inventory":{"status":"error","error":"git-pkgs: exit 1"},
				"sbom":{"status":"error","error":"git-pkgs: exit 1"}}}`,
		},
		{
			// The SKILL.md fallback shape for a wholesale script failure:
			// analyses is present but empty. Sections are not required so
			// schema validation still surfaces the top-level error.
			"../../skills/dependencies/schema.json",
			`{"schema_version":1,"analyses":{},"error":"git-pkgs init failed"}`,
		},
		{
			"../../skills/public-issue/schema.json",
			`{"upstream":"owner/repo","title":"Harden parser input handling",
			  "url":"https://github.com/owner/repo/issues/123","truncated":false,"error":null}`,
		},
		{
			"../../skills/public-issue/schema.json",
			`{"error":"finding is High severity; use private disclosure"}`,
		},
		{
			"../../skills/threat-model/schema.json",
			`{"spec_version":1,"repository":"https://github.com/o/r","commit":"abc1234",
			  "date":"2026-05-08","scope_subpath":null,"description":"x",
			  "confidence":{"documented":1,"inferred":2},
			  "components":[{"name":"core","entry_points":["f"],"touches":[],
			    "in_scope":true,"provenance":"documented","source":"README.md:1"}],
			  "out_of_scope":[{"item":"contrib/","reason":"unsupported",
			    "provenance":"documented","source":"contrib/README"}],
			  "trust_boundaries":[{"component":"core","boundary":"public API",
			    "reachability_precondition":"reachable from input bytes","provenance":"inferred"}],
			  "entry_points":[{"entry_point":"gzopen","parameter":"path",
			    "attacker_controllable":"no","caller_must_enforce":"sanitise","provenance":"inferred"}],
			  "environment":{"assumes":["C runtime"],"does_not":["open sockets"],"provenance":"inferred"},
			  "build_variants":{"not_applicable":true,"reason":"no flags"},
			  "adversaries":{"in_scope":["input supplier"],"out_of_scope":["caller"],"provenance":"inferred"},
			  "properties_provided":[{"property":"memory safety","violation_symptom":"OOB",
			    "severity_tier":"security","provenance":"documented","source":"SECURITY.md:8"}],
			  "properties_not_provided":[{"property":"bounded output","reason":"caller's job",
			    "false_friend":false,"provenance":"inferred"}],
			  "attack_classes":["compression oracle"],
			  "downstream_responsibilities":["cap output size"],
			  "known_misuse":[{"pattern":"CRC as MAC","why_unsafe":"not a MAC","instead":"HMAC"}],
			  "known_non_findings":[{"reported_as":"strcpy in gzlib.c","why_safe":"bounded",
			    "cites":"properties_provided[0]"}],
			  "dispositions":["valid","valid_hardening","out_of_model_trusted_input",
			    "out_of_model_adversary","out_of_model_unsupported_component",
			    "out_of_model_non_default_build","by_design_disclaimed",
			    "known_non_finding","model_gap"],
			  "open_questions":[{"claim":"path is trusted","field":"entry_points","proposed":"yes"}]}`,
		},
		{
			"../../skills/recon/schema.json",
			`{"focus_areas":[{"name":"XML parser",
			  "surface":"External XML documents supplied by library callers.",
			  "paths":["lib/xmlparse.c","lib/xmlrole.c"]}],
			  "notes":["Examples and vendored code were excluded."]}`,
		},
		{
			"../../skills/history/schema.json",
			`{"schema_version":1,
			  "analyzed_head":"0123456789abcdef0123456789abcdef01234567",
			  "continuation":{"base":null,"after":"abcdef0123456789abcdef0123456789abcdef01"},
			  "scope_ref":"","scope_subpath":"","partial":true,
			  "gaps":["Candidate pagination is incomplete."],
			  "cache":{"reused":false,"previous_head":null,"invalidated_reason":"no prior cache"},
			  "candidate_stats":{"matched":2,"reviewed":2,"security_fixes":1,"not_security":1,"unclear":0},
			  "fixes":[{"commit":"abcdef0123456789abcdef0123456789abcdef01",
			    "title":"fix parser bounds check",
			    "description":"The patch rejects lengths beyond the destination buffer before copying.",
			    "code_paths":["src/parser.c"],"vuln_type":"out-of-bounds write","cve_if_any":null}]}`,
		},
		{
			"../../skills/history/schema.json",
			`{"error":"src is not a Git repository"}`,
		},
		{
			"../../skills/critic/schema.json",
			`{"production_viability":"VIABLE","source_state":"PRESENT",
			  "reason":"Makefile and release workflow compile src/parser.c into the default binary.",
			  "counterevidence":[],"attacker_position":"unauthenticated network client",
			  "preconditions":["default server configuration"],
			  "impact":"attacker-controlled bytes reach the vulnerable parser",
			  "likelihood":"likely","applied_adjustments":[],
			  "facts_that_would_change_the_result":["release build disables the parser"]}`,
		},
		{
			"../../skills/critic/schema.json",
			`{"production_viability":"VIABLE","source_state":"MOVED",
			  "reason":"The relocated parser is linked into the release binary.",
			  "counterevidence":[],"attacker_position":"remote client","preconditions":[],
			  "impact":"code execution","likelihood":"plausible","applied_adjustments":[],
			  "facts_that_would_change_the_result":[]}`,
		},
		{
			"../../skills/critic/schema.json",
			`{"production_viability":"SAMPLE_OR_TEST","source_state":"MOVED",
			  "reason":"The relocated parser now exists only under tests.",
			  "counterevidence":[],"attacker_position":"test author","preconditions":[],
			  "impact":"test process aborts","likelihood":"unlikely","applied_adjustments":[],
			  "facts_that_would_change_the_result":[]}`,
		},
		{
			"../../skills/verify/schema.json",
			`{"status":"confirmed","preflight":{"classification":"local-safe","justification":"local file input"},
				  "attack_tree":{"goal":"Trigger parser panic","root_id":"AT1","verdict":"reachable","nodes":[
			    {"id":"AT1","parent_id":null,"kind":"goal","description":"Trigger parser panic","status":"satisfied","evidence":"attempts 1-3 panic"},
			    {"id":"AT2","parent_id":"AT1","kind":"entry_point","description":"Call public Parse","status":"satisfied","evidence":"api.go:18"},
				    {"id":"AT3","parent_id":"AT2","kind":"sink","description":"Reach parser sink","status":"satisfied","evidence":"parser.go:42"}],"blockers":[]},
				  "severity_prerequisites":{"attacker_position":{"value":"remote_unauthenticated","evidence":"public parser accepts remote bytes"},"user_interaction":{"value":"none","evidence":"request alone triggers parsing"},"outcome_determinism":{"value":"deterministic","evidence":"3/3 attempts panic"},"impact":{"value":"code_execution_or_equivalent","evidence":"memory corruption reaches an attacker-controlled write"},"existing_capability":{"value":"none","evidence":"no prior host access is required"}},
			  "attempts":[
			    {"number":1,"outcome":"reproduced","evidence":"boom","failure_class":"panic","crash_site":"parser.go:42"},
			    {"number":2,"outcome":"reproduced","evidence":"boom","failure_class":"panic","crash_site":"parser.go:42"},
			    {"number":3,"outcome":"reproduced","evidence":"boom","failure_class":"panic","crash_site":"parser.go:42"}],
			  "criteria":{
			    "poc_well_formed":{"verdict":"pass","method":"run","evidence":"parsed","counterevidence":"","proof_gap":"","confidence":"high"},
			    "reproduces_three_of_three":{"verdict":"pass","method":"run three times","evidence":"3/3","counterevidence":"","proof_gap":"","confidence":"high"},
			    "claimed_failure_class":{"verdict":"pass","method":"trace","evidence":"panic","counterevidence":"","proof_gap":"","confidence":"high"},
			    "public_interface_to_first_party_sink":{"verdict":"pass","method":"stack","evidence":"public API to parser.go","counterevidence":"","proof_gap":"","confidence":"high"},
			    "deterministic":{"verdict":"pass","method":"compare","evidence":"same site","counterevidence":"","proof_gap":"","confidence":"high"},
			    "control_bypass":{"matched_controls":["web-authz"],"assessments":[{"control_id":"web-authz","disposition":"bypassed","evidence":"attempts reach the handler without authentication"}]}}}`,
		},
		{
			"../../skills/verify/schema.json",
			`{"status":"fixed","attack_tree":{"goal":"Trigger parser panic","root_id":"AT1","verdict":"blocked","nodes":[
			  {"id":"AT1","parent_id":null,"kind":"goal","description":"Trigger parser panic","status":"blocked","evidence":"length guard rejects input"},
				  {"id":"AT2","parent_id":"AT1","kind":"precondition","description":"Bypass length guard","status":"blocked","evidence":"parser.go:31 returns before the sink"}],"blockers":["parser.go:31 rejects oversized input"]},
				  "severity_prerequisites":{"attacker_position":{"value":"remote_unauthenticated","evidence":"public parser accepts remote bytes"},"user_interaction":{"value":"none","evidence":"request alone reaches the guard"},"outcome_determinism":{"value":"deterministic","evidence":"the guard blocks 3/3 attempts"},"impact":{"value":"code_execution_or_equivalent","evidence":"the original claim is memory corruption"},"existing_capability":{"value":"none","evidence":"no prior host access is required"}},
			  "attempts":[
			    {"number":1,"outcome":"not_reproduced","evidence":"guard returned error","failure_class":"","crash_site":""},
			    {"number":2,"outcome":"not_reproduced","evidence":"guard returned error","failure_class":"","crash_site":""},
			    {"number":3,"outcome":"not_reproduced","evidence":"guard returned error","failure_class":"","crash_site":""}],
			  "criteria":{
			    "poc_well_formed":{"verdict":"pass","method":"run","evidence":"parsed","counterevidence":"","proof_gap":"","confidence":"high"},
			    "reproduces_three_of_three":{"verdict":"fail","method":"run three times","evidence":"0/3","counterevidence":"","proof_gap":"","confidence":"high"},
			    "claimed_failure_class":{"verdict":"fail","method":"trace","evidence":"no failure","counterevidence":"","proof_gap":"","confidence":"high"},
			    "public_interface_to_first_party_sink":{"verdict":"pass","method":"stack","evidence":"public API reached guard","counterevidence":"","proof_gap":"","confidence":"high"},
			    "deterministic":{"verdict":"pass","method":"compare","evidence":"same guard in 3/3","counterevidence":"","proof_gap":"","confidence":"high"},
			    "control_bypass":{"matched_controls":[],"assessments":[],"unavailable_reason":"the repository threat model could not be read"}}}`,
		},
		{
			"../../skills/verify/schema.json",
			`{"status":"deferred","preflight":{"classification":"external-reach","justification":"curl https://example.com/callback"},
				  "attack_tree":{"goal":"Reach callback","root_id":"AT1","verdict":"not_attempted","nodes":[
				    {"id":"AT1","parent_id":null,"kind":"goal","description":"Reach callback","status":"not_attempted","evidence":"preflight requires external reach"}],"blockers":[]},
				  "severity_prerequisites":{"attacker_position":{"value":"not_attempted","evidence":"external-reach preflight blocked evaluation"},"user_interaction":{"value":"not_attempted","evidence":"external-reach preflight blocked evaluation"},"outcome_determinism":{"value":"not_attempted","evidence":"external-reach preflight blocked evaluation"},"impact":{"value":"not_attempted","evidence":"external-reach preflight blocked evaluation"},"existing_capability":{"value":"not_attempted","evidence":"external-reach preflight blocked evaluation"}},
			  "attempts":[
			    {"number":1,"outcome":"not_attempted","evidence":"external reach prohibited","failure_class":"","crash_site":""},
			    {"number":2,"outcome":"not_attempted","evidence":"external reach prohibited","failure_class":"","crash_site":""},
			    {"number":3,"outcome":"not_attempted","evidence":"external reach prohibited","failure_class":"","crash_site":""}],
			  "criteria":{
			    "poc_well_formed":{"verdict":"not_attempted","method":"preflight","evidence":"external reach","counterevidence":"","proof_gap":"execution","confidence":"high"},
			    "reproduces_three_of_three":{"verdict":"not_attempted","method":"preflight","evidence":"external reach","counterevidence":"","proof_gap":"execution","confidence":"high"},
			    "claimed_failure_class":{"verdict":"not_attempted","method":"preflight","evidence":"external reach","counterevidence":"","proof_gap":"execution","confidence":"high"},
			    "public_interface_to_first_party_sink":{"verdict":"not_attempted","method":"preflight","evidence":"external reach","counterevidence":"","proof_gap":"execution","confidence":"high"},
			    "deterministic":{"verdict":"not_attempted","method":"preflight","evidence":"external reach","counterevidence":"","proof_gap":"execution","confidence":"high"},
			    "control_bypass":{"matched_controls":[],"assessments":[]}}}`,
		},
		{
			"../../skills/reattack/schema.json",
			`{"outcome":"failed_to_bypass","variants":[
			  {"name":"v1","input":"a","origin":"generated","valid":true,"outcome":"blocked","same_bug_class":true,"same_sink":true,"failure_class":"","sink":"parser.go:42","evidence":"blocked at guard"},
			  {"name":"v2","input":"b","origin":"generated","valid":true,"outcome":"blocked","same_bug_class":true,"same_sink":true,"failure_class":"","sink":"parser.go:42","evidence":"blocked at guard"},
			  {"name":"v3","input":"c","origin":"generated","valid":true,"outcome":"blocked","same_bug_class":true,"same_sink":true,"failure_class":"","sink":"parser.go:42","evidence":"blocked at guard"}],
			  "benign_control":{"input":"ok","reached_sink":true,"crashed":false,"evidence":"returned expected result"},"notes":""}`,
		},
		{
			"../../skills/security-deep-dive/schema.json",
			`{"repository":"https://github.com/o/r","commit":"abc1234","spec_version":13,
			  "model":"claude","date":"2026-07-16","languages":["C"],
			  "boundaries":[{"actor":"library caller","trusted":"no","controls":"XML bytes","source":"README.md:1"},
			    {"actor":"CLI operator","trusted":"conditional","controls":"command-line input","source":"README.md:2"}],
			  "method":{"scope":"./src","grep_patterns":[{"class":"Memory safety","primitive":"realloc",
			    "command":"grep -rn 'realloc' ./src","hit_count":1,"inventory_sinks":["S1","S2"],"excluded_hits":[]}],
			    "inventory_count":2,"ruled_out_count":2,"unresolved_count":0},
			  "inventory":[{"id":"S1","location":"lib/parser.c:42","class":"Memory safety",
			    "boundary":"library caller","primitive":"realloc","consumes":"XML length"},
			    {"id":"S2","location":"lib/parser.c:42","class":"Memory safety",
			    "boundary":"CLI operator","primitive":"realloc","consumes":"command-line length"}],
			  "findings":[],"ruled_out":[{"sinks":["S1","S2"],"step":2,"reason":"Bounded by documented caller invariants."}],
			  "coverage":{"receipts":[{"path":"lib/parser.c","disposition":"reviewed_clean"}],
			    "surfaces":[{"name":"Memory safety","disposition":"reviewed_clean","evidence_ref":"lib/parser.c:42"}],
			    "open_questions":[],"dropped_findings":[]}}`,
		},
		{
			"../../skills/forensics/schema.json",
			`{"repository":"https://github.com/o/r","scope":"finding","finding_id":12,
			  "head":"0123456789abcdef0123456789abcdef01234567",
			  "window":{"from":"2026-01-10T00:00:00Z","to":"2026-01-17T00:00:00Z"},
			  "timeline":[{"time":"2026-01-12T14:03:00Z","source":"github","kind":"push",
			    "summary":"main changed","evidence":"public event 1","url":"https://api.github.com/repos/o/r/events"}],
			  "artifacts":[{"kind":"commit","identifier":"0123456789abcdef0123456789abcdef01234567",
			    "summary":"HEAD","url":null}],"indicators":[],
			  "assessment":{"status":"inconclusive","summary":"History is incomplete."},
			  "gaps":["The clone is shallow."],"notes":[],"error":null}`,
		},
		{
			"../../skills/forensics/schema.json",
			`{"error":"repository URL is unavailable"}`,
		},
		{
			"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Webhook branch name reaches a shell command",
			  "severity":"High","confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:88",
			  "reachability":"reachable","quality_tier":"high",
			  "trace":"The webhook branch parameter is concatenated into sh -c before the deployment command runs.",
			  "boundary":"An authenticated repository webhook supplies the branch name.",
			  "validation":"Static review confirmed the shell wrapper receives one command string and found no allowlist or argv conversion.",
			  "discovered_via":"source",
			  "rating":"High because an attacker controlling the webhook value can execute commands as the deployment worker.",
			  "references":[{"url":"https://github.com/owner/repo/security/advisories/GHSA-xxxx-yyyy-zzzz",
			    "summary":"Related advisory","tags":"advisory"}]}]}`,
		},
		{
			"../../skills/audit-injection/schema.json",
			`{"findings":[]}`,
		},
		{
			"../../skills/audit-exfil/schema.json",
			`{"findings":[{"id":"F001","title":"Webhook URL fetch can reach internal metadata service",
			  "severity":"High","confidence":"high","cwe":"CWE-918","location":"internal/webhooks/route:v2/fetch.go:91",
			  "reachability":"reachable","quality_tier":"high",
			  "trace":"The webhook endpoint stores a caller-provided callback URL and later passes it to http.Client.Do.",
			  "boundary":"An authenticated project member controls the callback URL, while the worker can reach internal services.",
			  "validation":"Static review confirmed the request follows redirects and found no host, scheme, or private-IP allowlist.",
			  "discovered_via":"source",
			  "rating":"High because a project member can make the server disclose cloud metadata or internal service responses.",
			  "references":[{"url":"https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
			    "summary":"SSRF overview","tags":"ssrf"}]}]}`,
		},
		{
			"../../skills/audit-exfil/schema.json",
			`{"findings":[]}`,
		},
		{
			"../../skills/audit-authz/schema.json",
			`{"findings":[{"id":"F001","title":"Invoice lookup omits tenant ownership",
			  "severity":"High","confidence":"high","cwe":"CWE-639","location":"internal/invoices/show.go:74",
			  "reachability":"reachable","quality_tier":"high",
			  "trace":"The authenticated endpoint passes the caller-controlled invoice ID to a global lookup and returns the row.",
			  "boundary":"A tenant member may supply another tenant's invoice ID.",
			  "validation":"Static review resolved the route middleware and repository helper, then confirmed neither checks invoice tenant membership.",
			  "discovered_via":"source",
			  "rating":"High because any authenticated tenant member can read another tenant's billing record.",
			  "references":[{"url":"https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
			    "summary":"OWASP API1:2023 Broken Object Level Authorization","tags":"authorization,idor"}]}]}`,
		},
		{
			"../../skills/audit-authz/schema.json",
			`{"findings":[]}`,
		},
		{
			"../../skills/audit-pii/schema.json",
			`{"findings":[{"id":"F001","title":"Customer email is written to an analytics event",
			  "severity":"Medium","confidence":"high","cwe":"CWE-359","location":"internal/analytics/signup.go:64",
			  "reachability":"reachable","quality_tier":"high",
			  "trace":"The signup handler passes the account email to the analytics properties map without redaction.",
			  "boundary":"A user email leaves the application database and is retained by the third-party analytics provider.",
			  "validation":"Static review confirmed this is a runtime account value, not an example literal, and found no hashing or analytics allowlist.",
			  "discovered_via":"source",
			  "rating":"Medium because every signup discloses a personal identifier to a durable third-party sink.",
			  "references":[{"url":"https://cwe.mitre.org/data/definitions/359.html",
			    "summary":"CWE-359","tags":"privacy,pii"}]}]}`,
		},
		{
			"../../skills/audit-pii/schema.json",
			`{"findings":[]}`,
		},
		{
			"../../skills/audit-memory/schema.json",
			`{"findings":[{"id":"F001","title":"Overflowed growth leaves parser buffer undersized",
			  "severity":"High","confidence":"high","cwe":"CWE-787","location":"lib/xmlparse.c:418",
			  "reachability":"reachable","quality_tier":"high",
			  "trace":"A library caller's XML token length reaches bytes * 2 in size_t; the wrapped allocation is smaller after overflow and the decoder writes the full token.",
			  "boundary":"The public parser API accepts untrusted XML bytes and reaches the first-party token buffer in the library build.",
			  "validation":"The literal realloc inventory hit was traced through the local wrapper; neither the wrapper nor callers check multiplication overflow before allocation.",
			  "discovered_via":"source",
			  "rating":"High because a crafted document can cause an out-of-bounds write in applications embedding the parser.",
			  "references":[{"url":"https://cwe.mitre.org/data/definitions/787.html",
			    "summary":"CWE-787","tags":"memory-safety,out-of-bounds-write"}]}]}`,
		},
		{
			"../../skills/audit-memory/schema.json",
			`{"findings":[]}`,
		},
		{
			"../../skills/variants/schema.json",
			`{"findings":[{"id":"F1","title":"Variant of finding #42: archive extraction escapes destination",
			  "severity":"High","confidence":"high","cwe":"CWE-22","location":"pkg/archive/legacy.go:88",
			  "reachability":"reachable","quality_tier":"high",
			  "trace":"Caller-provided archive entry names reach filepath.Join before file creation.",
			  "boundary":"The public extraction API accepts caller-provided archives and entry names.",
			  "validation":"Variant analysis of finding #42 used rg for filepath.Join and verified this path has no containment guard.",
			  "prior_art":"Variant analysis of finding #42 (archive extraction traversal).",
			  "discovered_via":"source",
			  "rating":"High impact because a crafted archive can create files outside the destination root."}]}`,
		},
		{
			"../../skills/variants/schema.json",
			`{"findings":[]}`,
		},
		{
			"../../skills/variants/schema.json",
			`{"findings":[{"id":"F2","title":"Variant of finding #42: lower-confidence lead",
			  "severity":"Medium","confidence":"medium","cwe":"CWE-22","location":"pkg/archive/experimental.go:29",
			  "reachability":"reachable","quality_tier":"medium","trace":"Input reaches the legacy extraction helper.",
			  "boundary":"The public extraction API accepts caller-provided archives.",
			  "validation":"Variant analysis of finding #42 identified the candidate.",
			  "prior_art":"Variant analysis of finding #42 (archive extraction traversal).",
			  "discovered_via":"source","rating":"Medium pending further validation."}]}`,
		},
		{
			"../../skills/vuln-scan/schema.json",
			`{"findings":[{"id":"F001","title":"Archive extraction writes outside the target directory",
			  "severity":"High","confidence":"medium","cwe":"CWE-22","location":"pkg/archive/extract.go:88",
			  "locations":["pkg/archive/extract.go:71"],"reachability":"reachable","quality_tier":"high",
			  "trace":"Archive entry names flow from ParseArchive to filepath.Join before Create.",
			  "boundary":"The public extraction API accepts caller-provided archives and does not document trusted entry names.",
			  "validation":"Static-only review checked for Clean, EvalSymlinks, and containment checks before file creation.",
			  "rating":"High impact because traversal can overwrite files outside the extraction root; medium confidence because no PoC was executed."}]}`,
		},
		{
			"../../skills/vuln-scan/schema.json",
			`{"findings":[]}`,
		},
		{
			"../../skills/advisory-deep-dive/schema.json",
			`{"audits":[{"advisory_uuid":"GHSA-xxxx-yyyy-zzzz","status":"bypass",
			  "evidence":"Repro fired at HEAD via percent-encoded separators.","finding_ids":["F001"]}],
			  "findings":[{"id":"F001","title":"Bypass of GHSA-xxxx path-traversal fix",
			  "severity":"High","confidence":"medium","cwe":"CWE-22","location":"lib/extract.rb:88",
			  "reachability":"reachable","quality_tier":"high",
			  "trace":"Percent-encoded separators skip the added guard and reach File.open.",
			  "boundary":"The public extract API accepts caller-supplied archive entry names.",
			  "validation":"Repro run against HEAD; the encoded entry escaped the destination root.",
			  "prior_art":"Descends from GHSA-xxxx-yyyy-zzzz.",
			  "rating":"High: the shipped fix blocklists literal ../ but not its encodings.",
			  "references":[{"url":"https://github.com/advisories/GHSA-xxxx-yyyy-zzzz","tags":"advisory"},
			    {"url":"https://github.com/o/r/commit/deadbeef","tags":"patch"}]}]}`,
		},
		{
			"../../skills/advisory-deep-dive/schema.json",
			`{"audits":[{"advisory_uuid":"GHSA-aaaa-bbbb-cccc","status":"fixed",
			  "evidence":"Original repro fails at HEAD; no bypass or sibling survived."}],"findings":[]}`,
		},
		{
			"../../skills/advisory-deep-dive/schema.json",
			`{"audits":[],"findings":[]}`,
		},
	}
	for _, tc := range cases {
		schema := loadBundledSchema(t, tc.schema)
		if got := ValidateReportSchema(schema, tc.report); got != "" {
			t.Errorf("%s rejected sample: %s\nreport: %s", tc.schema, got, tc.report)
		}
	}
}

func TestSecurityDeepDiveSchemaRejectsInvalidCoverage(t *testing.T) {
	const base = `{
		"repository":"https://github.com/o/r","commit":"abc1234","spec_version":14,
		"model":"claude","date":"2026-08-27","languages":["Go"],
		"boundaries":[{"actor":"caller","trusted":"no","controls":"bytes","source":"README.md:1"}],
		"method":{"scope":"./src","grep_patterns":[],"inventory_count":0,"ruled_out_count":0,"unresolved_count":0},
		"inventory":[],"findings":[],"ruled_out":[],
		"coverage":{"receipts":[]}}
	`
	schema := loadBundledSchema(t, "../../skills/security-deep-dive/schema.json")
	if got := ValidateReportSchema(schema, base); got != "" {
		t.Fatalf("valid coverage rejected: %s", got)
	}
	tests := []struct {
		name   string
		claim  map[string]any
		needle string
	}{
		{
			name:   "unknown disposition",
			claim:  map[string]any{"receipts": []any{map[string]any{"path": "a.go", "disposition": "complete"}}},
			needle: "/coverage/receipts/0/disposition",
		},
		{
			name:   "unfinished receipt without reason",
			claim:  map[string]any{"receipts": []any{map[string]any{"path": "a.go", "disposition": "failed"}}},
			needle: "/coverage/receipts/0",
		},
		{
			name:   "worker-owned completeness",
			claim:  map[string]any{"receipts": []any{}, "completeness": "complete"},
			needle: "/coverage",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var report map[string]any
			if err := json.Unmarshal([]byte(base), &report); err != nil {
				t.Fatal(err)
			}
			report[coverage.ReportMetadataKey] = tc.claim
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if got := ValidateReportSchema(schema, string(raw)); !strings.Contains(got, tc.needle) {
				t.Fatalf("error = %q, want containing %q", got, tc.needle)
			}
		})
	}
}

// TestSecurityDeepDiveSchemaFindingSummary pins the optional, non-empty
// string summary on a deep-dive finding.
func TestSecurityDeepDiveSchemaFindingSummary(t *testing.T) {
	report := func(summary string) string {
		return `{
		"repository":"https://github.com/o/r","commit":"abc1234","spec_version":14,
		"model":"claude","date":"2026-08-27","languages":["Go"],
		"boundaries":[{"actor":"caller","trusted":"no","controls":"bytes","source":"README.md:1"}],
		"method":{"scope":"./src","grep_patterns":[],"inventory_count":1,"ruled_out_count":0,"unresolved_count":0},
		"inventory":[{"id":"S1","location":"a.go:1","class":"Validation","boundary":"caller","consumes":"bytes"}],
		"findings":[{"id":"F1","sinks":["S1"],"title":"t","severity":"Low","cwe":"CWE-20","location":"a.go:1",
		  "reachability":"reachable","quality_tier":"low","trace":"t","boundary":"b","validation":"v","rating":"r"` +
			summary + `}],
		"ruled_out":[]}`
	}
	schema := loadBundledSchema(t, "../../skills/security-deep-dive/schema.json")
	for name, summary := range map[string]string{
		"absent":  "",
		"present": `,"summary":"In widget 1.2.0, Parse accepts any input. It needs no configuration. It reads past the buffer. The PoC crashed Parse on Linux 6.8."`,
	} {
		if got := ValidateReportSchema(schema, report(summary)); got != "" {
			t.Errorf("%s summary rejected: %s", name, got)
		}
	}
	for name, summary := range map[string]string{
		"empty":      `,"summary":""`,
		"not string": `,"summary":["a","b"]`,
	} {
		if got := ValidateReportSchema(schema, report(summary)); !strings.Contains(got, "/findings/0/summary") {
			t.Errorf("%s summary: error = %q, want one at /findings/0/summary", name, got)
		}
	}
}

func TestBundledSchemas_rejectBadShapes(t *testing.T) {
	cases := []struct {
		schema string
		report string
		want   string
	}{
		{"../../skills/triage/schema.json", `{"triggered":"not-a-list"}`, "/triggered"},
		{"../../skills/triage/schema.json", `{"triggered":["Bad Name"]}`, "/triggered/0"},
		{"../../skills/triage/schema.json", `{"release_watch":["55"]}`, "/release_watch/0"},
		{"../../skills/bandit/schema.json",
			`{"findings":[{"id":"F1","title":"B608","severity":"Severe","location":"app.py:9"}]}`,
			"/findings/0/severity"},
		{"../../skills/betterleaks/schema.json",
			`{"findings":[{"id":"F1","title":"github-pat","severity":"Severe","location":"app.py:9"}]}`,
			"/findings/0/severity"},
		{"../../skills/repo-overview/schema.json", `{"languages":"go"}`, "/languages"},
		{"../../skills/sbom/schema.json", `{"bomFormat":"SPDX","specVersion":"1.5"}`, "/bomFormat"},
		{"../../skills/sbom/schema.json", `{"specVersion":"1.5"}`, "bomFormat"},
		{"../../skills/sbom/schema.json", `{}`, "oneOf"},
		{"../../skills/dependencies/schema.json", `{"schema_version":1}`, "analyses"},
		{"../../skills/dependencies/schema.json",
			`{"schema_version":1,"analyses":{"inventory":{"status":"maybe"}}}`,
			"/analyses/inventory"},
		{"../../skills/dependencies/schema.json",
			`{"schema_version":1,"analyses":{"inventory":{"status":"ok"},"licenses":{"status":"ok"}}}`,
			"/analyses"},
		{"../../skills/advisories/schema.json",
			`{"advisories":[{"uuid":"u1","severity":"HIGHISH"}]}`,
			"/advisories/0/severity"},
		{"../../skills/public-issue/schema.json",
			`{"upstream":"owner/repo","url":"https://github.com/owner/repo/issues/123"}`, "oneOf"},
		{"../../skills/threat-model/schema.json", `{"spec_version":2}`, "/spec_version"},
		{"../../skills/recon/schema.json", `{"focus_areas":[{"name":"parser","surface":"bytes","paths":[]}],"notes":[]}`, "/focus_areas/0/paths"},
		{"../../skills/critic/schema.json",
			`{"production_viability":"NON_VIABLE","source_state":"MISSING","reason":"path absent",
			  "counterevidence":[],"attacker_position":"unknown","preconditions":[],
			  "impact":"unknown","likelihood":"unknown",
			  "applied_adjustments":[],"facts_that_would_change_the_result":[]}`,
			"/production_viability"},
		{"../../skills/critic/schema.json",
			`{"production_viability":"VIABLE","source_state":"PRESENT","reason":"ships",
			  "counterevidence":[],"attacker_position":"remote","preconditions":[],
			  "impact":"execution","likelihood":"likely",
			  "applied_adjustments":[{"kind":"cap","reason":"x","severity_before":"High","severity_after":"Low"}],
			  "facts_that_would_change_the_result":[]}`,
			"/applied_adjustments"},
		{"../../skills/history/schema.json",
			`{"schema_version":1,"analyzed_head":"abc","continuation":null,"scope_ref":"","scope_subpath":"",
			  "partial":false,"gaps":[],"cache":{"reused":false,"previous_head":null,"invalidated_reason":null},
			  "candidate_stats":{"matched":0,"reviewed":0,"security_fixes":0,"not_security":0,"unclear":0},"fixes":[]}`,
			"/analyzed_head"},
		{"../../skills/history/schema.json",
			`{"schema_version":1,"analyzed_head":"0123456789abcdef0123456789abcdef01234567",
			  "continuation":null,
			  "scope_ref":"","scope_subpath":"","partial":false,"gaps":[],
			  "cache":{"reused":false,"previous_head":null,"invalidated_reason":null},
			  "candidate_stats":{"matched":1,"reviewed":1,"security_fixes":1,"not_security":0,"unclear":0},
			  "fixes":[{"commit":"abcdef0123456789abcdef0123456789abcdef01","title":"fix",
			    "description":"fix","code_paths":["../outside.c"],"vuln_type":"bounds","cve_if_any":null}]}`,
			"/fixes/0/code_paths/0"},
		{"../../skills/history/schema.json",
			`{"schema_version":1,"analyzed_head":"0123456789abcdef0123456789abcdef01234567",
			  "continuation":{"base":null,"after":"abcdef0123456789abcdef0123456789abcdef01"},
			  "scope_ref":"","scope_subpath":"","partial":false,"gaps":[],
			  "cache":{"reused":false,"previous_head":null,"invalidated_reason":null},
			  "candidate_stats":{"matched":1,"reviewed":1,"security_fixes":0,"not_security":1,"unclear":0},
			  "fixes":[]}`,
			"validation failed"},
		{"../../skills/verify/schema.json",
			`{"status":"confirmed","attack_tree":{"goal":"Trigger panic","root_id":"AT1","verdict":"reachable","nodes":[
			  {"id":"AT1","parent_id":null,"kind":"goal","description":"Trigger panic","status":"satisfied","evidence":"attempts 1-3"},
			  {"id":"AT2","parent_id":"AT1","kind":"entry_point","description":"Call public API","status":"satisfied","evidence":"api.go:1"},
				  {"id":"AT3","parent_id":"AT2","kind":"sink","description":"Reach sink","status":"satisfied","evidence":"x.go:1"}],"blockers":[]},"severity_prerequisites":{"attacker_position":{"value":"remote_unauthenticated","evidence":"public API"},"user_interaction":{"value":"none","evidence":"request only"},"outcome_determinism":{"value":"deterministic","evidence":"same input"},"impact":{"value":"code_execution_or_equivalent","evidence":"claimed panic"},"existing_capability":{"value":"none","evidence":"no prior access"}},"attempts":[
			  {"number":1,"outcome":"reproduced","evidence":"x","failure_class":"panic","crash_site":"x.go:1"},
			  {"number":2,"outcome":"reproduced","evidence":"x","failure_class":"panic","crash_site":"x.go:1"},
			  {"number":3,"outcome":"not_reproduced","evidence":"clean","failure_class":"","crash_site":""}],
			  "criteria":{
			    "poc_well_formed":{"verdict":"pass","method":"run","evidence":"x","counterevidence":"","proof_gap":"","confidence":"high"},
			    "reproduces_three_of_three":{"verdict":"fail","method":"run","evidence":"2/3","counterevidence":"","proof_gap":"","confidence":"high"},
			    "claimed_failure_class":{"verdict":"pass","method":"trace","evidence":"x","counterevidence":"","proof_gap":"","confidence":"high"},
			    "public_interface_to_first_party_sink":{"verdict":"pass","method":"trace","evidence":"x","counterevidence":"","proof_gap":"","confidence":"high"},
			    "deterministic":{"verdict":"fail","method":"compare","evidence":"flaky","counterevidence":"","proof_gap":"","confidence":"high"},
			    "control_bypass":{"matched_controls":[],"assessments":[]}}}`,
			"/attempts/2/outcome"},
		{"../../skills/verify/schema.json",
			`{"status":"not_attempted","attack_tree":{"goal":"Trigger panic","root_id":"AT1","verdict":"not_attempted","nodes":[
				  {"id":"AT1","parent_id":null,"kind":"goal","description":"Trigger panic","status":"satisfied","evidence":"setup failed"}],"blockers":[]},
				  "severity_prerequisites":{"attacker_position":{"value":"not_attempted","evidence":"setup failed"},"user_interaction":{"value":"not_attempted","evidence":"setup failed"},"outcome_determinism":{"value":"not_attempted","evidence":"setup failed"},"impact":{"value":"not_attempted","evidence":"setup failed"},"existing_capability":{"value":"not_attempted","evidence":"setup failed"}},
			  "attempts":[
			  {"number":1,"outcome":"not_attempted","evidence":"setup failed","failure_class":"","crash_site":""},
			  {"number":2,"outcome":"not_attempted","evidence":"setup failed","failure_class":"","crash_site":""},
			  {"number":3,"outcome":"not_attempted","evidence":"setup failed","failure_class":"","crash_site":""}],
			  "criteria":{
			    "poc_well_formed":{"verdict":"not_attempted","method":"setup","evidence":"failed","counterevidence":"","proof_gap":"runtime","confidence":"low"},
			    "reproduces_three_of_three":{"verdict":"not_attempted","method":"setup","evidence":"failed","counterevidence":"","proof_gap":"runtime","confidence":"low"},
			    "claimed_failure_class":{"verdict":"not_attempted","method":"setup","evidence":"failed","counterevidence":"","proof_gap":"runtime","confidence":"low"},
			    "public_interface_to_first_party_sink":{"verdict":"not_attempted","method":"setup","evidence":"failed","counterevidence":"","proof_gap":"runtime","confidence":"low"},
			    "deterministic":{"verdict":"not_attempted","method":"setup","evidence":"failed","counterevidence":"","proof_gap":"runtime","confidence":"low"},
			    "control_bypass":{"matched_controls":[],"assessments":[]}}}`,
			"/attack_tree/nodes/0/status"},
		{"../../skills/reattack/schema.json",
			`{"outcome":"inconclusive","variants":[{"name":"v1","input":"a","valid":true,"outcome":"blocked","same_bug_class":true,"same_sink":true,"failure_class":"","sink":"parser.go:42","evidence":"blocked"}],"benign_control":{"input":"","reached_sink":false,"crashed":false,"evidence":"harness unavailable"},"notes":""}`,
			"/variants/0"},
		{"../../skills/security-deep-dive/schema.json",
			`{"repository":"https://github.com/o/r","commit":"abc1234","spec_version":13,
			  "model":"claude","date":"2026-07-16","languages":["C"],"boundaries":[],
			  "inventory":[],"findings":[],"ruled_out":[]}`,
			"method"},
		{"../../skills/forensics/schema.json",
			`{"repository":"https://github.com/o/r","scope":"repository","finding_id":null,"head":null,
			  "window":{"from":null,"to":null},"timeline":[],"artifacts":[],"indicators":[],
			  "assessment":{"status":"maybe","summary":"unknown"},"gaps":[],"notes":[]}`,
			"/assessment/status"},
		{"../../skills/forensics/schema.json",
			`{"error":"repository URL is unavailable","repository":"https://github.com/o/r"}`,
			"oneOf"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Bad injection confidence","severity":"High",
			  "confidence":"maybe","cwe":"CWE-78","location":"internal/hooks/run.go:88",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/confidence"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Bad injection location","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/location"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Missing CWE","severity":"High",
			  "confidence":"high","cwe":"","location":"internal/hooks/run.go:88",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/cwe"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Zero line number","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:0",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/location"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Leading-zero line number","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:08",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/location"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Wrong provenance","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:88",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"documentation","rating":"x"}]}`,
			"/findings/0/discovered_via"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Missing provenance","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:88",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","rating":"x"}]}`,
			"/findings/0"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Harness-only injection","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:88",
			  "reachability":"harness_only","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/reachability"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"Low-quality injection","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:88",
			  "reachability":"reachable","quality_tier":"low","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/quality_tier"},
		{"../../skills/audit-injection/schema.json",
			`{"findings":[{"id":"F001","title":"String references","severity":"High",
			  "confidence":"high","cwe":"CWE-78","location":"internal/hooks/run.go:88",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x",
			  "references":["https://example.com/advisory"]}]}`,
			"/findings/0/references/0"},
		{"../../skills/audit-exfil/schema.json",
			`{"findings":[{"id":"F001","title":"Harness-only SSRF","severity":"High",
			  "confidence":"high","cwe":"CWE-918","location":"internal/webhooks/fetch.go:91",
			  "reachability":"harness_only","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/reachability"},
		{"../../skills/audit-exfil/schema.json",
			`{"findings":[{"id":"F001","title":"Low-quality file read","severity":"High",
			  "confidence":"high","cwe":"CWE-22","location":"internal/files/read.go:24",
			  "reachability":"reachable","quality_tier":"low","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/quality_tier"},
		{"../../skills/audit-exfil/schema.json",
			`{"findings":[{"id":"F001","title":"String references","severity":"High",
			  "confidence":"high","cwe":"CWE-918","location":"internal/webhooks/fetch.go:91",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x",
			  "references":["https://example.com/advisory"]}]}`,
			"/findings/0/references/0"},
		{"../../skills/audit-authz/schema.json",
			`{"findings":[{"id":"F001","title":"Harness-only IDOR","severity":"High",
			  "confidence":"high","cwe":"CWE-639","location":"internal/invoices/show.go:74",
			  "reachability":"harness_only","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/reachability"},
		{"../../skills/audit-authz/schema.json",
			`{"findings":[{"id":"F001","title":"Low-quality tenant bypass","severity":"High",
			  "confidence":"high","cwe":"CWE-863","location":"internal/invoices/show.go:74",
			  "reachability":"reachable","quality_tier":"low","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/quality_tier"},
		{"../../skills/audit-authz/schema.json",
			`{"findings":[{"id":"F001","title":"Wrong provenance","severity":"High",
			  "confidence":"high","cwe":"CWE-862","location":"internal/admin/delete.go:51",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"documentation","rating":"x"}]}`,
			"/findings/0/discovered_via"},
		{"../../skills/audit-authz/schema.json",
			`{"findings":[{"id":"F001","title":"String references","severity":"High",
			  "confidence":"high","cwe":"CWE-639","location":"internal/invoices/show.go:74",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x",
			  "references":["https://example.com/advisory"]}]}`,
			"/findings/0/references/0"},
		{"../../skills/audit-authz/schema.json",
			`{"findings":[{"id":"F001","title":"Invalid confidence","severity":"High",
			  "confidence":"certain","cwe":"CWE-639","location":"internal/invoices/show.go:74",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/confidence"},
		{"../../skills/audit-authz/schema.json",
			`{"findings":[{"id":"F001","title":"Location without line","severity":"High",
			  "confidence":"high","cwe":"CWE-639","location":"internal/invoices/show.go",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/location"},
		{"../../skills/audit-pii/schema.json",
			`{"findings":[{"id":"F001","title":"Low-quality PII resemblance","severity":"Medium",
			  "confidence":"high","cwe":"CWE-359","location":"fixtures/profile.json:12",
			  "reachability":"reachable","quality_tier":"low","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/quality_tier"},
		{"../../skills/audit-pii/schema.json",
			`{"findings":[{"id":"F001","title":"Non-reachable PII candidate","severity":"Medium",
			  "confidence":"high","cwe":"CWE-359","location":"fixtures/profile.json:12",
			  "reachability":"unclear","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/reachability"},
		{"../../skills/audit-memory/schema.json",
			`{"findings":[{"id":"F001","title":"Unproven resize candidate","severity":"High",
			  "confidence":"high","cwe":"CWE-787","location":"lib/parser.c:88",
			  "reachability":"harness_only","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/reachability"},
		{"../../skills/audit-memory/schema.json",
			`{"findings":[{"id":"F001","title":"Low-quality lifetime candidate","severity":"High",
			  "confidence":"high","cwe":"CWE-416","location":"lib/callback.c:119",
			  "reachability":"reachable","quality_tier":"low","trace":"x","boundary":"x",
			  "validation":"x","discovered_via":"source","rating":"x"}]}`,
			"/findings/0/quality_tier"},
		{"../../skills/variants/schema.json",
			`{"findings":[{"id":"F1","title":"Variant of finding #42: weak confidence","severity":"High",
			  "confidence":"maybe","cwe":"CWE-22","location":"pkg/archive/legacy.go:88",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"Variant analysis of finding #42 checked the candidate.","prior_art":"Variant analysis of finding #42.",
			  "discovered_via":"source","rating":"x"}]}`,
			"/findings/0/confidence"},
		{"../../skills/variants/schema.json",
			`{"findings":[{"id":"F1","title":"Variant of finding #42: unclear reachability","severity":"High",
			  "confidence":"high","cwe":"CWE-22","location":"pkg/archive/legacy.go:88",
			  "reachability":"unclear","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"Variant analysis of finding #42 checked the candidate.","prior_art":"Variant analysis of finding #42.",
			  "discovered_via":"source","rating":"x"}]}`,
			"/findings/0/reachability"},
		{"../../skills/variants/schema.json",
			`{"findings":[{"id":"F1","title":"Variant of finding #42: missing source link","severity":"High",
			  "confidence":"high","cwe":"CWE-22","location":"pkg/archive/legacy.go:88",
			  "reachability":"reachable","quality_tier":"high","trace":"x","boundary":"x",
			  "validation":"checked","prior_art":"Related archive extraction review.",
			  "discovered_via":"source","rating":"x"}]}`,
			"/findings/0/prior_art"},
		{"../../skills/vuln-scan/schema.json",
			`{"findings":[{"id":"F001","title":"Bad confidence","severity":"High",
			  "confidence":"maybe","cwe":"CWE-22","location":"pkg/archive/extract.go:88","reachability":"reachable",
			  "quality_tier":"high","trace":"x","boundary":"x","validation":"x","rating":"x"}]}`,
			"/findings/0/confidence"},
		{"../../skills/vuln-scan/schema.json",
			`{"findings":[{"id":"F001","title":"Bad location","severity":"High","confidence":"high",
			  "cwe":"CWE-22","location":"pkg/archive/extract.go","reachability":"reachable",
			  "quality_tier":"high","trace":"x","boundary":"x","validation":"x","rating":"x"}]}`,
			"/findings/0/location"},
		{"../../skills/advisory-deep-dive/schema.json",
			`{"audits":[],"findings":[{"id":"F001","title":"String references, not objects","severity":"High",
			  "confidence":"high","cwe":"CWE-22","location":"lib/extract.rb:88","reachability":"reachable",
			  "quality_tier":"high","trace":"x","boundary":"x","validation":"x","rating":"x",
			  "references":["https://github.com/advisories/GHSA-xxxx-yyyy-zzzz"]}]}`,
			"/findings/0/references/0"},
		{"../../skills/advisory-deep-dive/schema.json",
			`{"audits":[{"advisory_uuid":"u1","status":"held","evidence":"x"}],"findings":[]}`,
			"/audits/0/status"},
		{"../../skills/threat-model/schema.json",
			`{"spec_version":1,"repository":"https://x","commit":"abc1234","date":"2026-01-01",
			  "description":"x","components":[{"name":"c","entry_points":[],"touches":[],
			  "in_scope":true,"provenance":"guessed"}],"out_of_scope":[],"trust_boundaries":[
			  {"component":"c","boundary":"x","provenance":"inferred"}],"entry_points":[],
			  "environment":{"assumes":[],"does_not":[],"provenance":"inferred"},
			  "adversaries":{"in_scope":[],"out_of_scope":[],"provenance":"inferred"},
			  "properties_provided":[],"properties_not_provided":[],
			  "downstream_responsibilities":[],"known_misuse":[],"known_non_findings":[],
			  "dispositions":["valid","valid_hardening","out_of_model_trusted_input",
			  "out_of_model_adversary","out_of_model_unsupported_component",
			  "out_of_model_non_default_build","by_design_disclaimed","known_non_finding",
			  "model_gap"],"open_questions":[]}`,
			"/components/0/provenance"},
	}
	for _, tc := range cases {
		schema := loadBundledSchema(t, tc.schema)
		got := ValidateReportSchema(schema, tc.report)
		if got == "" {
			t.Errorf("%s accepted bad report %s", tc.schema, tc.report)
			continue
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.schema, got, tc.want)
		}
	}
}

func TestVerifySchema_rejectsAttackTreeVerdictContradictions(t *testing.T) {
	criterion := func(verdict string) map[string]any {
		return map[string]any{
			"verdict": verdict, "method": "run", "evidence": "observed",
			"counterevidence": "", "proof_gap": "", "confidence": "high",
		}
	}
	base := map[string]any{
		"status": "confirmed",
		"attack_tree": map[string]any{
			"goal": "Trigger parser panic", "root_id": "AT1", "verdict": "reachable",
			"nodes": []any{
				map[string]any{"id": "AT1", "parent_id": nil, "kind": "goal", "description": "Trigger parser panic", "status": "satisfied", "evidence": "attempts 1-3 panic"},
				map[string]any{"id": "AT2", "parent_id": "AT1", "kind": "entry_point", "description": "Call public Parse", "status": "satisfied", "evidence": "api.go:18"},
				map[string]any{"id": "AT3", "parent_id": "AT2", "kind": "sink", "description": "Reach parser sink", "status": "satisfied", "evidence": "parser.go:42"},
			},
			"blockers": []any{},
		},
		"severity_prerequisites": map[string]any{
			"attacker_position":   map[string]any{"value": "remote_unauthenticated", "evidence": "public API"},
			"user_interaction":    map[string]any{"value": "none", "evidence": "request only"},
			"outcome_determinism": map[string]any{"value": "deterministic", "evidence": "3/3 attempts"},
			"impact":              map[string]any{"value": "code_execution_or_equivalent", "evidence": "code execution"},
			"existing_capability": map[string]any{"value": "none", "evidence": "no prior access"},
		},
		"attempts": []any{
			map[string]any{"number": 1, "outcome": "reproduced", "evidence": "boom", "failure_class": "panic", "crash_site": "parser.go:42"},
			map[string]any{"number": 2, "outcome": "reproduced", "evidence": "boom", "failure_class": "panic", "crash_site": "parser.go:42"},
			map[string]any{"number": 3, "outcome": "reproduced", "evidence": "boom", "failure_class": "panic", "crash_site": "parser.go:42"},
		},
		"criteria": map[string]any{
			"poc_well_formed":                      criterion("pass"),
			"reproduces_three_of_three":            criterion("pass"),
			"claimed_failure_class":                criterion("pass"),
			"public_interface_to_first_party_sink": criterion("pass"),
			"deterministic":                        criterion("pass"),
			"control_bypass": map[string]any{
				"matched_controls": []any{},
				"assessments":      []any{},
			},
		},
	}
	tests := []struct {
		name    string
		mutate  func(map[string]any)
		wantErr string
	}{
		{
			name: "reachable tree with blocker",
			mutate: func(report map[string]any) {
				report["attack_tree"].(map[string]any)["blockers"] = []any{"length guard"}
			},
			wantErr: "/attack_tree",
		},
		{
			name: "blocked tree without blocker",
			mutate: func(report map[string]any) {
				report["status"] = "inconclusive"
				tree := report["attack_tree"].(map[string]any)
				tree["verdict"] = "blocked"
				tree["nodes"].([]any)[0].(map[string]any)["status"] = "blocked"
			},
			wantErr: "/attack_tree",
		},
		{
			name: "blocked tree without blocked node",
			mutate: func(report map[string]any) {
				report["status"] = "inconclusive"
				tree := report["attack_tree"].(map[string]any)
				tree["verdict"] = "blocked"
				tree["blockers"] = []any{"length guard"}
			},
			wantErr: "/attack_tree",
		},
		{
			name: "confirmed with held control",
			mutate: func(report map[string]any) {
				report["criteria"].(map[string]any)["control_bypass"] = map[string]any{
					"matched_controls": []any{"web-authz"},
					"assessments": []any{map[string]any{
						"control_id": "web-authz", "disposition": "held", "evidence": "router rejected the request",
					}},
				}
			},
			wantErr: "/criteria/control_bypass",
		},
		{
			name: "missing control bypass gate",
			mutate: func(report map[string]any) {
				delete(report["criteria"].(map[string]any), "control_bypass")
			},
			wantErr: "/criteria",
		},
		{
			name: "missing severity prerequisites",
			mutate: func(report map[string]any) {
				delete(report, "severity_prerequisites")
			},
			wantErr: "missing property 'severity_prerequisites'",
		},
		{
			name: "invalid attacker position",
			mutate: func(report map[string]any) {
				report["severity_prerequisites"].(map[string]any)["attacker_position"].(map[string]any)["value"] = "internet"
			},
			wantErr: "/severity_prerequisites/attacker_position",
		},
		{
			name: "active report cannot skip prerequisite",
			mutate: func(report map[string]any) {
				report["severity_prerequisites"].(map[string]any)["user_interaction"].(map[string]any)["value"] = "not_attempted"
			},
			wantErr: "/severity_prerequisites/user_interaction/value",
		},
		{
			name: "unavailable control resolution with matched IDs",
			mutate: func(report map[string]any) {
				report["criteria"].(map[string]any)["control_bypass"] = map[string]any{
					"matched_controls": []any{"web-authz"},
					"assessments": []any{map[string]any{
						"control_id": "web-authz", "disposition": "bypassed", "evidence": "attempt bypassed router",
					}},
					"unavailable_reason": "the repository threat model could not be read",
				}
			},
			wantErr: "/criteria/control_bypass",
		},
	}

	schema := loadBundledSchema(t, "../../skills/verify/schema.json")
	rawBase, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := ValidateReportSchema(schema, string(rawBase)); got != "" {
		t.Fatalf("base report rejected: %s\nreport: %s", got, rawBase)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(base)
			if err != nil {
				t.Fatal(err)
			}
			var report map[string]any
			if err := json.Unmarshal(raw, &report); err != nil {
				t.Fatal(err)
			}
			tc.mutate(report)
			raw, err = json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if got := ValidateReportSchema(schema, string(raw)); !strings.Contains(got, tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", got, tc.wantErr)
			}
		})
	}
}

// TestMinimizeSchema checks the minimize skill's schema: a minimized report
// needs both runs, three reproducing attempts and a non-empty reproducer,
// while the other statuses may leave the reproducer empty.
func TestMinimizeSchema(t *testing.T) {
	schema := loadBundledSchema(t, "../../skills/minimize/schema.json")
	for _, report := range []string{
		`{"status":"minimized",
			  "preflight":{"classification":"local-safe","justification":"./build/parse < input.bin"},
			  "original":{"failure_class":"heap-buffer-overflow","crash_site":"src/index.c:212","lines":46},
			  "minimized":{"failure_class":"heap-buffer-overflow","crash_site":"src/index.c:212","lines":7,"attempts_reproduced":3},
			  "removed":"- the worker threads: one thread reaches the same overflow",
			  "reproducer":"` + "```sh filename=run.sh\\n./build/parse < input.bin\\n```" + `",
			  "notes":""}`,
		`{"status":"not_reduced",
			  "preflight":{"classification":"local-safe","justification":"python3 poc.py"},
			  "original":{"failure_class":"command injection","crash_site":"app/run.py:30","lines":12},
			  "reproducer":"","notes":"every removal lost the injection",
			  "different_bug":{"failure_class":"unhandled exception","crash_site":"app/parse.py:8",
			    "evidence":"KeyError on an empty header","reproducer":"` + "```python filename=poc.py\\nparse({})\\n```" + `"}}`,
		`{"status":"deferred",
			  "preflight":{"classification":"external-reach","justification":"curl https://example.com"},
			  "reproducer":"","notes":"the reproduction contacts example.com"}`,
	} {
		if got := ValidateReportSchema(schema, report); got != "" {
			t.Errorf("rejected valid report: %s\n%s", got, report)
		}
	}
	rejects := []struct{ report, want string }{
		{`{"status":"shrunk","preflight":{"classification":"local-safe","justification":"x"},"reproducer":"","notes":""}`,
			"/status"},
		{`{"status":"minimized","preflight":{"classification":"local-safe","justification":"x"},
			  "original":{"failure_class":"overflow","crash_site":"a.c:1"},
			  "minimized":{"failure_class":"overflow","crash_site":"a.c:1","attempts_reproduced":2},
			  "removed":"threads","reproducer":"x","notes":""}`,
			"/minimized/attempts_reproduced"},
		{`{"status":"minimized","preflight":{"classification":"local-safe","justification":"x"},
			  "original":{"failure_class":"overflow","crash_site":"a.c:1"},
			  "minimized":{"failure_class":"overflow","crash_site":"a.c:1","attempts_reproduced":3},
			  "removed":"threads","reproducer":"","notes":""}`,
			"/reproducer"},
		{`{"status":"minimized","preflight":{"classification":"local-safe","justification":"x"},
			  "reproducer":"x","notes":""}`,
			"original"},
	}
	for _, tc := range rejects {
		got := ValidateReportSchema(schema, tc.report)
		if !strings.Contains(got, tc.want) {
			t.Errorf("error = %q, want containing %q for %s", got, tc.want, tc.report)
		}
	}
}
