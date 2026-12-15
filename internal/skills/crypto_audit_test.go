package skills

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestBundledCryptoAuditMetadata(t *testing.T) {
	dir := filepath.Join("..", "..", "skills", "audit-crypto")
	skill, err := ParseFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if skill.Name != "audit-crypto" || skill.OutputKind != "findings" || skill.Model != "high" || skill.MaxTurns != 48 || skill.MinConfidence != "high" || skill.SchemaJSON == "" {
		t.Fatalf("invalid audit metadata: %+v", skill)
	}
	// Cryptographic code often sits in generated or assembly-adjacent trees,
	// so only dependency and root-level build output is excluded.
	for _, path := range []string{"sealbox/seal.py", "src/kem/mlkem.c", "crypto/internal/generated/field.go", "lib/build/keys.rs", "src/target/kdf.rs"} {
		if !PathIncluded(path, skill.Paths, skill.IgnorePaths) {
			t.Errorf("excluded %s", path)
		}
	}
	for _, path := range []string{"node_modules/lib/index.js", "vendor/dep/dep.go", "third_party/lib/a.c", "dist/crypto.js", "target/debug/kem", ".cache/entry", "crypto.min.js"} {
		if PathIncluded(path, skill.Paths, skill.IgnorePaths) {
			t.Errorf("included %s", path)
		}
	}
	ref, err := os.ReadFile(filepath.Join(dir, "references", "threat-model.md"))
	if err != nil {
		t.Fatal(err)
	}
	// Findings persist these links as references, so each must name a
	// CWE definition page and nothing else on the CWE site.
	definition := regexp.MustCompile(`^https://cwe\.mitre\.org/data/definitions/[0-9]+\.html$`)
	links := regexp.MustCompile(`https?://cwe\.mitre\.org[^\s)\]]*`).FindAllString(string(ref), -1)
	if len(links) == 0 {
		t.Error("reference must link CWE definitions")
	}
	for _, link := range links {
		if !definition.MatchString(link) {
			t.Errorf("CWE link %q is not a definition page link", link)
		}
	}
	for _, section := range []string{"Reference and limits", "Actors and assets", "Nonces, IVs and key reuse", "Authentication of ciphertexts", "Key derivation, passwords and randomness", "Secret-dependent comparison and timing", "Algorithm selection, negotiation and downgrade", "Signature, certificate and token verification", "Post-quantum and hybrid constructions", "Placeholder and absent implementations", "Key and secret lifecycle", "Evidence discipline"} {
		if !strings.Contains(string(ref), "## "+section) {
			t.Errorf("reference missing %q", section)
		}
	}
}

func TestBundledCryptoInventoryMetadata(t *testing.T) {
	dir := filepath.Join("..", "..", "skills", "crypto-inventory")
	skill, err := ParseFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if skill.Name != "crypto-inventory" || skill.OutputKind != "freeform" || skill.SchemaJSON == "" {
		t.Fatalf("invalid inventory metadata: %+v", skill)
	}
	// The inventory reads resolved versions from manifests, lockfiles and
	// bundled copies of libraries.
	for _, path := range []string{"vendor/modules.txt", "third_party/openssl/VERSION.dat", "Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "package-lock.json", "services/api/requirements.txt", ".github/workflows/release.yml"} {
		if !PathIncluded(path, skill.Paths, skill.IgnorePaths) {
			t.Errorf("excluded %s", path)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "references", "libraries.md")); err != nil {
		t.Fatal(err)
	}
}
