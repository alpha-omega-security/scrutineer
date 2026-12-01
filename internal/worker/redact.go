package worker

import (
	"os"
	"regexp"
	"slices"
	"strings"

	"scrutineer/internal/db"
)

// Agents can read the scan token from context.json. They can also read a model
// proxy token or the host model credentials from their environment. PoC capture
// and the scan log both redact them.
var modelProxyTokenPattern = regexp.MustCompile(modelProxyTokenPrefix + `[0-9a-f]{64}`)

var credentialEnvSuffixes = []string{"_API_KEY", "_TOKEN", "_AUTH_CONTENT", "_SECRET"}

// minCredentialBytes keeps short flag values such as GH_TOKEN=1 from
// rejecting every PoC or log line that contains the same characters.
const minCredentialBytes = 16

// scanCredentials lists the secrets a scan can leak: its API token plus host
// credentials from the environment.
func scanCredentials(scan *db.Scan) []string {
	var credentials []string
	if scan.APIToken != "" {
		credentials = append(credentials, scan.APIToken)
	}
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if len(value) < minCredentialBytes {
			continue
		}
		if slices.ContainsFunc(credentialEnvSuffixes, func(suffix string) bool { return strings.HasSuffix(key, suffix) }) {
			credentials = append(credentials, value)
		}
	}
	return credentials
}

// redactText replaces model proxy tokens and every non-empty credential in text
// with "[redacted]".
func redactText(text string, credentials []string) string {
	text = modelProxyTokenPattern.ReplaceAllString(text, "[redacted]")
	for _, credential := range credentials {
		if credential == "" {
			continue
		}
		text = strings.ReplaceAll(text, credential, "[redacted]")
	}
	return text
}
