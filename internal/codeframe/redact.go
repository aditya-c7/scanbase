package codeframe

import (
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

const redacted = "[redacted]"

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`(?:sk|rk)_live_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_\-]{16,}|xai-[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`xox[abprs]-[A-Za-z0-9\-]{10,}|npm_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_\-]{30,}`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----.*`),
}

var (
	assignSecret = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z0-9_]*["']?\s*(?::=|=|:)\s*)("[^"]{6,}"|'[^']{6,}'|` + "`[^`]{6,}`" + `)`)
	envSecret    = regexp.MustCompile(`^(\s*(?:export\s+|ENV\s+)?[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*=\s*)([^\s"'$]{6,})`)
	urlCreds     = regexp.MustCompile(`([a-z][a-z0-9+.\-]*://[^/\s:@"']+:)[^@\s"']+@`)
)

// Redact masks credential-looking values so reports never print raw secrets.
func Redact(s string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, redacted)
	}
	s = assignSecret.ReplaceAllString(s, "${1}\""+redacted+"\"")
	s = envSecret.ReplaceAllString(s, "${1}"+redacted)
	return urlCreds.ReplaceAllString(s, "${1}"+redacted+"@")
}

// IsSecret reports whether a finding is about an exposed credential.
func IsSecret(f finding.Finding) bool {
	return f.Category == finding.CatSecret || strings.HasPrefix(f.RuleID, "secret.") || f.RuleID == "docker.secret-env" || strings.Contains(f.RuleID, "jwt-hardcoded")
}
