package worker

import (
	"os"
	"strings"
	"testing"
)

const cryptoAuditFinding = `{"id":"F1","title":"Sealer restarts its nonce counter for every instance created from one key","severity":"High","confidence":"high","cwe":"CWE-323","location":"sealbox/seal.py:36","reachability":"reachable","quality_tier":"high","trace":"Sealer.__init__ sets the message counter to zero and seal packs it as the nonce. Services create one Sealer per connection from the shared key, so the first message of every connection is encrypted with the keystream for nonce zero.","boundary":"A network observer who records two connections recovers the XOR of their plaintexts without the key.","validation":"Static trace finds no random nonce component, persisted counter or per-connection key between the shared key and _keystream.","discovered_via":"source","rating":"High: confidentiality of sealed messages is lost across connections.","references":[{"url":"https://cwe.mitre.org/data/definitions/323.html","summary":"CWE-323 reusing a nonce, key pair in encryption","tags":"cwe"}]}`

func cryptoAuditReport(findings string) string {
	return `{"review_status":"reviewed","findings":[` + findings + `],"notes":"Static source review only.","scope":"Message sealing and token signing.","source_sink_inventory":["sealbox/seal.py:36 derives the nonce from a per-instance counter before generating keystream."],"negative_results":["sealbox/token.py:38 compares the signature in constant time before reading the claims."],"unverified_assumptions":["How the deploying services store and rotate the shared key was not available in the checkout."],"design_properties":["sealbox/seal.py:52 authenticates the nonce, header length, header and body."]}`
}

func TestCryptoAuditSchemaAndIngestion(t *testing.T) {
	report := cryptoAuditReport(cryptoAuditFinding)
	if detail := ValidateReportSchema(loadBundledSchema(t, "../../skills/audit-crypto/schema.json"), report); detail != "" {
		t.Fatal(detail)
	}
	findings, refs := ingestModeAuditReport(t, report)
	if len(findings) != 1 || findings[0].CWE != "CWE-323" || findings[0].Location != "sealbox/seal.py:36" {
		t.Fatalf("findings=%+v", findings)
	}
	if len(refs) != 1 || refs[0].URL != "https://cwe.mitre.org/data/definitions/323.html" {
		t.Fatalf("references=%+v", refs)
	}
}

func TestCryptoAuditSchemaRejectsInvalidReports(t *testing.T) {
	checkModeSchemaRejectsInvalid(t, modeSchemaCase{
		schemaPath: "../../skills/audit-crypto/schema.json", report: cryptoAuditReport, finding: cryptoAuditFinding,
		reference:    `{"url":"https://cwe.mitre.org/data/definitions/323.html","summary":"CWE-323 reusing a nonce, key pair in encryption","tags":"cwe"}`,
		nonMatchNote: "fetch.py only compares a SHA-256 digest with one library call.",
	})
}

func TestCryptoInventorySchema(t *testing.T) {
	schema := loadBundledSchema(t, "../../skills/crypto-inventory/schema.json")
	const classical = `{"id":"U1","purpose":"key-exchange","algorithm":"X25519 (TLS 1.3)","quantum_vulnerable":true,"provider":"crypto/tls","provider_version":"go 1.25","role":"configuration","location":"internal/net/client.go:41","data_lifetime":"long-lived","key_lifetime":"ephemeral","control":"project","on_by_default":"yes","pq_path":"needs-config","evidence":"CurvePreferences lists X25519 only."}`
	const runtimeDefault = `{"id":"U5","purpose":"key-exchange","algorithm":"X25519 (TLS 1.3)","quantum_vulnerable":true,"provider":"libcurl","role":"runtime-default","location":"fetch.c:20","data_lifetime":"unknown","control":"platform","on_by_default":"unknown","pq_path":"unknown"}`
	const caCert = `{"id":"U7","purpose":"certificate","algorithm":"ECDSA P-256","quantum_vulnerable":true,"provider":"step-ca","role":"configuration","location":"pki/ca.json:14","chain_role":"intermediate","data_lifetime":"long-lived","key_lifetime":"long-term","control":"project","pq_path":"unknown"}`
	const draftKyber = `{"id":"U6","purpose":"key-exchange","algorithm":"X25519Kyber768Draft00","quantum_vulnerable":false,"pre_standard":true,"provider":"crypto/tls","provider_version":"go 1.23","role":"runtime-default","location":"main.go:9","control":"project","pq_path":"needs-upgrade"}`
	const hybrid = `{"id":"U2","purpose":"key-exchange","algorithm":"X25519MLKEM768","quantum_vulnerable":false,"provider":"crypto/tls","role":"configuration","location":"internal/net/server.go:12","pq_path":"in-use"}`
	const mldsa = `{"id":"U3","purpose":"signature","algorithm":"ML-DSA-65","quantum_vulnerable":false,"provider":"first-party","role":"first-party-implementation","location":"sign/mldsa.go:80","pq_path":"in-use"}`
	const sntrup = `{"id":"U8","purpose":"key-exchange","algorithm":"sntrup761x25519-sha512","quantum_vulnerable":false,"provider":"OpenSSH","provider_version":"9.6","role":"runtime-default","location":"deploy/sshd_config:1","pq_path":"in-use"}`
	const mac = `{"id":"U4","purpose":"mac","algorithm":"HMAC-SHA-256","quantum_vulnerable":false,"provider":"crypto/hmac","role":"direct-call","location":"a.go:3","pq_path":"not-applicable"}`
	const library = `{"name":"crypto/tls","ecosystem":"go","version":"go 1.25","manifest":"go.mod","relation":"direct","pq_support":"needs-config"}`
	const blocker = `{"location":"internal/update/manifest.go:18","description":"64-byte signature field with no algorithm identifier."}`
	report := func(status, libraries, uses, blockers string) string {
		return `{"status":"` + status + `","summary":"TLS through crypto/tls.","libraries":[` + libraries + `],"uses":[` + uses + `],"agility_blockers":[` + blockers + `]}`
	}
	for _, tc := range []struct {
		name, report string
		valid        bool
	}{
		{"classical only", report("classical-only", library, classical+","+mac, blocker), true},
		{"partial", report("partial", library, classical+","+hybrid, ""), true},
		{"post-quantum signing", report("post-quantum", "", mldsa+","+mac, ""), true},
		{"symmetric only", report("symmetric-only", "", mac, ""), true},
		{"dependency only", report("dependency-only", library, "", ""), true},
		{"no cryptography", report("no-cryptography", "", "", ""), true},
		{"P-256 intermediate certificate", report("classical-only", "", caCert, ""), true},
		{"chain role on a key exchange", report("classical-only", library, strings.Replace(classical, `"id":"U1"`, `"id":"U1","chain_role":"leaf"`, 1), ""), false},
		{"unknown chain role value", report("classical-only", "", strings.Replace(caCert, `"chain_role":"intermediate"`, `"chain_role":"issuer"`, 1), ""), false},
		{"runtime-default connection", report("classical-only", library, runtimeDefault, ""), true},
		{"draft Kyber alone is classical-only", report("classical-only", library, draftKyber, ""), true},
		{"draft Kyber beside a hybrid is partial", report("partial", library, draftKyber+","+hybrid, ""), true},
		{"sntrup761 hybrid is in use", report("post-quantum", "", sntrup, ""), true},

		{"draft Kyber marked in-use", report("partial", library, classical+","+strings.Replace(draftKyber, `"pq_path":"needs-upgrade"`, `"pq_path":"in-use"`, 1), ""), false},
		{"draft Kyber reported as post-quantum", report("post-quantum", library, draftKyber, ""), false},
		{"draft Kyber beside a hybrid reported as post-quantum", report("post-quantum", library, draftKyber+","+hybrid, ""), false},
		{"draft Kyber marked quantum-vulnerable", report("classical-only", library, strings.Replace(draftKyber, `"quantum_vulnerable":false`, `"quantum_vulnerable":true,"data_lifetime":"unknown"`, 1), ""), false},
		{"draft Kyber name without the pre-standard flag", report("post-quantum", library, strings.Replace(strings.Replace(draftKyber, `"pre_standard":true,`, "", 1), `"pq_path":"needs-upgrade"`, `"pq_path":"in-use"`, 1), ""), false},
		{"certificate without a chain role", report("classical-only", "", strings.Replace(caCert, `"chain_role":"intermediate",`, "", 1), ""), false},
		{"pre-standard MAC", report("symmetric-only", "", strings.Replace(mac, `"id":"U4"`, `"id":"U4","pre_standard":true`, 1), ""), false},
		{"vulnerable use without control", report("classical-only", library, strings.Replace(classical, `"control":"project",`, "", 1), ""), false},
		{"unknown control value", report("classical-only", library, strings.Replace(classical, `"control":"project"`, `"control":"vendor"`, 1), ""), false},
		{"boolean on_by_default", report("classical-only", library, strings.Replace(classical, `"on_by_default":"yes"`, `"on_by_default":true`, 1), ""), false},
		{"unknown key lifetime value", report("classical-only", library, strings.Replace(classical, `"key_lifetime":"ephemeral"`, `"key_lifetime":"forever"`, 1), ""), false},

		{"no-cryptography with a use", report("no-cryptography", "", mac, ""), false},
		{"no-cryptography with a blocker", report("no-cryptography", "", "", blocker), false},
		{"dependency-only without a library", report("dependency-only", "", "", ""), false},
		{"dependency-only with a use", report("dependency-only", library, mac, ""), false},
		{"symmetric-only with a classical use", report("symmetric-only", library, classical, ""), false},
		{"symmetric-only without uses", report("symmetric-only", "", "", ""), false},
		{"classical-only without a vulnerable use", report("classical-only", "", mac, ""), false},
		{"classical-only with a hybrid use", report("classical-only", library, classical+","+hybrid, ""), false},
		{"partial without a post-quantum use", report("partial", library, classical, ""), false},
		{"partial without a vulnerable use", report("partial", "", hybrid, ""), false},
		{"post-quantum without uses", report("post-quantum", "", "", ""), false},
		{"post-quantum with only classical RSA", report("post-quantum", library, classical, ""), false},
		{"post-quantum with only a MAC", report("post-quantum", "", mac, ""), false},
		{"unknown status", report("ready", library, classical, ""), false},

		{"vulnerable use marked not-applicable", report("classical-only", library, strings.Replace(classical, `"pq_path":"needs-config"`, `"pq_path":"not-applicable"`, 1), ""), false},
		{"vulnerable use marked in-use", report("partial", library, strings.Replace(classical, `"pq_path":"needs-config"`, `"pq_path":"in-use"`, 1), ""), false},
		{"post-quantum signature marked not-applicable", report("post-quantum", "", hybrid+","+strings.Replace(mldsa, `"pq_path":"in-use"`, `"pq_path":"not-applicable"`, 1), ""), false},
		{"MAC marked quantum-vulnerable", report("classical-only", "", strings.Replace(mac, `"quantum_vulnerable":false`, `"quantum_vulnerable":true,"data_lifetime":"unknown"`, 1), ""), false},
		{"vulnerable use without lifetime", report("classical-only", library, strings.Replace(classical, `"data_lifetime":"long-lived",`, "", 1), ""), false},
		{"location without line", report("classical-only", library, strings.Replace(classical, "client.go:41", "client.go", 1), ""), false},
		{"finding-shaped extra key", report("classical-only", library, strings.Replace(classical, `"id":"U1"`, `"id":"U1","severity":"High"`, 1), ""), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if detail := ValidateReportSchema(schema, tc.report); (detail == "") != tc.valid {
				t.Fatalf("valid=%t detail=%q", tc.valid, detail)
			}
		})
	}
}

// The worked example in the skill must satisfy its own schema.
func TestCryptoInventoryExampleMatchesSchema(t *testing.T) {
	body, err := os.ReadFile("../../skills/crypto-inventory/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(body), "```json\n")
	example, _, closed := strings.Cut(rest, "\n```")
	if !ok || !closed {
		t.Fatal("SKILL.md has no json example")
	}
	if detail := ValidateReportSchema(loadBundledSchema(t, "../../skills/crypto-inventory/schema.json"), example); detail != "" {
		t.Fatal(detail)
	}
}
