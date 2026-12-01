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

var credentialEnvSuffixes = []string{"_API_KEY", "_TOKEN", "_AUTH_CONTENT", "_SECRET", "_ACCESS_KEY", "_PASSWORD"}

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
// with "[redacted]". Matches are found against the original text then merged,
// so a credential nested in or overlapping another is covered by one marker.
func redactText(text string, credentials []string) string {
	var spans [][2]int
	for _, m := range modelProxyTokenPattern.FindAllStringIndex(text, -1) {
		spans = append(spans, [2]int{m[0], m[1]})
	}
	for _, credential := range credentials {
		if credential == "" {
			continue
		}
		for from := 0; from < len(text); {
			i := strings.Index(text[from:], credential)
			if i < 0 {
				break
			}
			spans = append(spans, [2]int{from + i, from + i + len(credential)})
			from += i + 1
		}
	}
	if len(spans) == 0 {
		return text
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })

	var out strings.Builder
	last := 0
	cur := spans[0]
	flush := func() {
		out.WriteString(text[last:cur[0]])
		out.WriteString("[redacted]")
		last = cur[1]
	}
	for _, span := range spans[1:] {
		if span[0] <= cur[1] {
			cur[1] = max(cur[1], span[1])
			continue
		}
		flush()
		cur = span
	}
	flush()
	out.WriteString(text[last:])
	return out.String()
}
