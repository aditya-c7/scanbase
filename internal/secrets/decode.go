package secrets

import (
	"encoding/base64"
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

var reB64 = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?:[^A-Za-z0-9+/=]|$)`)

// decodePass tries one bounded base64 decode of candidate tokens and rescans
// the decoded text with the same rules.
func decodePass(path string, lines []string, have []Match) []Match {
	seen := map[string]bool{}
	for _, m := range have {
		seen[m.Value] = true
	}
	var extra []Match
	for i, line := range lines {
		for _, m := range reB64.FindAllStringSubmatch(line, 4) {
			raw, err := base64.StdEncoding.DecodeString(m[1])
			if err != nil || len(raw) < 8 || len(raw) > 256 {
				continue
			}
			text := string(raw)
			if !printable(text) {
				continue
			}
			for _, hit := range scanMatches(path, []byte(text), false) {
				if seen[hit.Value] {
					continue
				}
				seen[hit.Value] = true
				hit.Finding.Line = i + 1
				hit.Finding.File = path
				hit.Finding.Evidence = append(hit.Finding.Evidence, "recovered from base64")
				hit.Finding.Snippet = redact(strings.TrimSpace(line), m[1])
				extra = append(extra, hit)
			}
		}
	}
	return extra
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x09 || (s[i] > 0x0d && s[i] < 0x20) {
			return false
		}
	}
	return finding.Lines([]byte(s)) != nil
}
