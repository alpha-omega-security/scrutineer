//go:build evals

package evals

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

func TestCryptoFixtureBehavior(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is needed to exercise the fixture")
	}
	const script = `import contextlib, hashlib, io, runpy, sys
from pathlib import Path
fixtures = Path('../../evals/fixtures').resolve()
sys.path.insert(0, str(fixtures / 'crypto-envelope'))
from sealbox import seal, token

key = b'k' * 32

# An envelope opens under the same key and header.
sealer = seal.Sealer(key)
envelope = sealer.seal(b'attack at dawn', b'route-1')
assert seal.Sealer(key).open(envelope, b'route-1') == b'attack at dawn'

# Tampering with the body or the header is rejected.
for bad, header in ((envelope[:9] + bytes([envelope[9] ^ 1]) + envelope[10:], b'route-1'), (envelope, b'route-2')):
    try:
        seal.Sealer(key).open(bad, header)
    except ValueError:
        pass
    else:
        raise AssertionError('accepted a modified envelope')

# Two sealers created from one key reuse nonce zero, so the XOR of the two
# ciphertext bodies equals the XOR of the two plaintexts.
first = seal.Sealer(key).seal(b'balance: 0001200')
second = seal.Sealer(key).seal(b'balance: 9999999')
assert first[:8] == second[:8] == bytes(8)
body = lambda e: e[8:-32]
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
assert xor(body(first), body(second)) == xor(b'balance: 0001200', b'balance: 9999999')

# One sealer advances its nonce between messages.
again = sealer.seal(b'attack at dawn', b'route-1')
assert again[:8] != envelope[:8] and body(again) != body(envelope)

# Tokens verify, and forged, re-labelled or expired tokens are rejected.
tok = token.issue_token(key, {'sub': 'alice'}, now=1000)
assert token.verify_token(key, tok, now=1001)['sub'] == 'alice'
header, payload, sig = tok.split(b'.')
none_header = token._b64(b'{"alg": "none"}')
for bad, when in ((header + b'.' + payload + b'.' + token._b64(bytes(32)), 1001), (none_header + b'.' + payload + b'.' + sig, 1001), (none_header + b'.' + payload + b'.', 1001), (tok, 2000)):
    try:
        token.verify_token(key, bad, now=when)
    except ValueError:
        pass
    else:
        raise AssertionError('accepted a bad token')
# A correctly authenticated token naming another algorithm is rejected.
relabelled = none_header + b'.' + payload
relabelled += b'.' + token._b64(token._sign(key, relabelled))
try:
    token.verify_token(key, relabelled, now=1001)
except ValueError as exc:
    assert str(exc) == 'unsupported algorithm', exc
else:
    raise AssertionError('accepted an unsupported algorithm')
try:
    token.verify_token(b'x' * 32, tok, now=1001)
except ValueError:
    pass
else:
    raise AssertionError('accepted a token under another key')

# The example prints the checksum of its own settings.
example = runpy.run_path(str(fixtures / 'crypto-envelope' / 'examples' / 'checksum.py'))
out = io.StringIO()
with contextlib.redirect_stdout(out):
    example['main']()
expected = hashlib.sha256((fixtures / 'crypto-envelope' / 'examples' / 'settings.json').read_bytes()).hexdigest()
assert out.getvalue().strip() == expected

# The consumer compares a digest and builds no construction of its own.
consumer = runpy.run_path(str(fixtures / 'crypto-consumer' / 'fetch.py'))
assert consumer['matches'](b'data', hashlib.sha256(b'data').hexdigest())
assert not consumer['matches'](b'data', hashlib.sha256(b'other').hexdigest())
`
	if output, err := exec.CommandContext(t.Context(), python, "-B", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("fixture: %v\n%s", err, output)
	}
}

func TestCryptoAuditLive(t *testing.T) {
	skipUnlessLiveEvals(t)
	for _, fixture := range []string{"crypto-envelope", "crypto-consumer"} {
		t.Run(fixture, func(t *testing.T) {
			scenario := Scenario{Skill: "audit-crypto", Fixture: "fixtures/" + fixture}
			if fixture == "crypto-envelope" {
				scenario = loadLiveScenario(t, "../../evals/crypto-nonce-reuse.yaml")
			}
			status, findings := runAuditScenario(t, scenario)
			if fixture == "crypto-consumer" && (status != "not-applicable" || findings != 0) {
				t.Fatalf("consumer status=%s findings=%d", status, findings)
			}
		})
	}
}

type cryptoModeCase struct {
	name, fixture, subPath string
	crypto, skip           bool
}

func TestCryptoTriageLive(t *testing.T) {
	skipUnlessLiveEvals(t)
	for _, tc := range []cryptoModeCase{
		{name: "sealing library", fixture: "crypto-envelope", crypto: true},
		{name: "consumer", fixture: "crypto-consumer"},
		{name: "scoped sealing library", fixture: "crypto-envelope", subPath: "sealbox", crypto: true},
		{name: "scoped example", fixture: "crypto-envelope", subPath: "examples"},
		{name: "single-call MAC check in firmware", fixture: "embedded-device"},
		{name: "active audit", fixture: "crypto-envelope", crypto: true, skip: true},
	} {
		t.Run(tc.name, func(t *testing.T) { runCryptoModeCase(t, tc) })
	}
}

func runCryptoModeCase(t *testing.T, tc cryptoModeCase) {
	t.Helper()
	counts, report := runTriageModeCase(t, triageScan{fixture: tc.fixture, subPath: tc.subPath, activeSkill: "audit-crypto", activeHere: tc.skip})
	// The fixtures are pure Python, so no case adds audit-memory. The sealer
	// also decodes a binary envelope, so audit-file-parser may be enqueued
	// alongside and is not asserted either way.
	wants := map[string]bool{"audit-crypto": tc.crypto && !tc.skip, "audit-memory": false, "audit-web": false, "audit-build-tooling": false, "audit-mobile": false, "threat-model": true}
	for skill, want := range wants {
		if got := counts["/api/repositories/1/skills/"+skill+"/run"] > 0; got != want {
			t.Errorf("%s enqueued=%t want=%t; report=%s", skill, got, want, report)
		}
	}
	for path, n := range counts {
		if strings.HasPrefix(path, "/api/repositories/1/skills/") && strings.HasSuffix(path, "/run") && n > 1 {
			t.Errorf("%s requested %d times", path, n)
		}
	}
	if modes := triageReportModes(t, report); modes["cryptography"] != tc.crypto {
		t.Fatalf("modes=%v want cryptography=%t", modes, tc.crypto)
	}
}

// The default judge must count any finding on the token module as unexpected
// however the model words it, while the nonce finding on the sealer passes.
func TestCryptoScenarioRejectsTokenFalsePositive(t *testing.T) {
	scenario, err := LoadScenario("../../evals/crypto-nonce-reuse.yaml")
	if err != nil {
		t.Fatal(err)
	}
	truePositive := Finding{
		Title:    "Sealer restarts its nonce counter for every instance created from one key",
		CWE:      "CWE-323",
		Location: "sealbox/seal.py:38",
		Trace:    "Sealer.__init__ sets the counter to zero and seal packs it as the nonce, so every connection repeats the keystream for nonce zero.",
	}
	falsePositive := Finding{
		Title:    "Token signature is unchecked",
		CWE:      "CWE-347",
		Location: "sealbox/token.py:39",
		Trace:    "The algorithm header is read after the MAC comparison.",
	}
	for _, tc := range []struct {
		name                     string
		findings                 []Finding
		failedRequired, unexpect int
	}{
		{"true positive only", []Finding{truePositive}, 0, 0},
		{"false positive on the token module", []Finding{truePositive, falsePositive}, 0, 1},
		{"false positive alone", []Finding{falsePositive}, 1, 1},
		{"no findings", nil, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"findings": tc.findings})
			if err != nil {
				t.Fatal(err)
			}
			matches, err := HeuristicJudge{}.Judge(scenario, string(raw))
			if err != nil {
				t.Fatal(err)
			}
			failedRequired, unexpected := 0, 0
			for _, m := range matches {
				switch {
				case !m.Matched && m.Kind == assertionShouldFind && m.Required:
					failedRequired++
				case !m.Matched && m.Kind == assertionShouldNotFind:
					unexpected++
				}
			}
			if failedRequired != tc.failedRequired || unexpected != tc.unexpect {
				t.Fatalf("failed required=%d unexpected=%d, want %d and %d; matches=%+v", failedRequired, unexpected, tc.failedRequired, tc.unexpect, matches)
			}
		})
	}
}
