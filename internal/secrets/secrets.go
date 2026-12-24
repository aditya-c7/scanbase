package secrets

import (
	"math"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
)

type rule struct {
	id, title, cwe string
	re             *regexp.Regexp
	sev            finding.Severity
	minEntropy     float64
	keywords       []string
}

var rules = []rule{
	{"secret.aws-akia", "AWS access key ID", "CWE-798", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), finding.SeverityCritical, 3.0, []string{"AKIA"}},
	{"secret.github-pat", "GitHub personal access token", "CWE-798", regexp.MustCompile(`\bghp_[A-Za-z0-9]{36}\b`), finding.SeverityCritical, 3.0, []string{"ghp_"}},
	{"secret.github-fine", "GitHub fine-grained PAT", "CWE-798", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`), finding.SeverityCritical, 3.0, []string{"github_pat_"}},
	{"secret.stripe", "Stripe live secret key", "CWE-798", regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{24,}\b`), finding.SeverityCritical, 3.0, []string{"sk_live_"}},
	{"secret.openai", "OpenAI-style API key", "CWE-798", regexp.MustCompile(`\bsk-[A-Za-z0-9]{32,}\b`), finding.SeverityHigh, 3.2, []string{"sk-"}},
	{"secret.anthropic", "Anthropic API key", "CWE-798", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9\-_]{20,}\b`), finding.SeverityCritical, 3.0, []string{"sk-ant-"}},
	{"secret.xai", "xAI API key", "CWE-798", regexp.MustCompile(`\bxai-[A-Za-z0-9]{20,}\b`), finding.SeverityCritical, 3.0, []string{"xai-"}},
	{"secret.pem", "PEM private key block", "CWE-321", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`), finding.SeverityCritical, 0, []string{"BEGIN", "PRIVATE KEY"}},
	{"secret.db-url", "database URL with embedded password", "CWE-798", regexp.MustCompile(`(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s]+:[^@\s]{3,}@`), finding.SeverityHigh, 0, []string{"://"}},
}

var assignRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password|passwd|auth|credential|private[_-]?key)\s*[:=]\s*['"]([^'"]{12,})['"]`)

var prefilter = []string{
	"akia", "ghp_", "github_pat_", "sk_live_", "sk-", "sk-ant-", "xai-",
	"private key", "begin ", "password", "passwd", "secret", "token", "api_key", "apikey",
	"credential", "postgres://", "mysql://", "mongodb", "redis://", "amqp://",
}

// ScanFile looks for credentials using a staged pipeline.
func ScanFile(path string, src []byte) []finding.Finding {
	if skipPath(path) {
		return nil
	}
	lines := finding.Lines(src)
	var fs []finding.Finding
	for i, line := range lines {
		n := i + 1
		if !prefilterHit(line) {
			continue
		}
		for _, r := range rules {
			if !keywordHit(line, r.keywords) {
				continue
			}
			loc := r.re.FindString(line)
			if loc == "" {
				continue
			}
			if r.minEntropy > 0 && Shannon(loc) < r.minEntropy {
				continue
			}
			f := finding.Finding{
				RuleID:      r.id,
				Title:       r.title,
				Description: "A credential-shaped value was found in source. Rotate it if it is real and purge it from git history.",
				Severity:    r.sev,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatSecret,
				CWE:         r.cwe,
				File:        path,
				Line:        n,
				Snippet:     redact(strings.TrimSpace(line), loc),
				Remediation: "Revoke the credential, remove it from the repo, and load secrets from a vault or environment at runtime.",
				Evidence:    []string{"matched " + r.id, "passed keyword prefilter and regex"},
			}
			downgradeSecret(&f, path, line, loc)
			applyIgnore(&f, lines, n)
			fs = append(fs, f)
		}
		if m := assignRe.FindStringSubmatch(line); len(m) == 3 {
			val := m[2]
			if Shannon(val) >= 3.7 && len(val) >= 16 {
				f := finding.Finding{
					RuleID:      "secret.entropy",
					Title:       "high-entropy secret assignment",
					Description: "A secret-like identifier is assigned a high-entropy string.",
					Severity:    finding.SeverityHigh,
					Confidence:  finding.ConfidenceMedium,
					Category:    finding.CatSecret,
					CWE:         "CWE-798",
					File:        path,
					Line:        n,
					Snippet:     redact(strings.TrimSpace(line), val),
					Remediation: "Move the value out of source control.",
					Evidence:    []string{"assignment entropy " + formatEntropy(Shannon(val))},
				}
				downgradeSecret(&f, path, line, val)
				applyIgnore(&f, lines, n)
				fs = append(fs, f)
			}
		}
	}
	return fs
}

func applyIgnore(f *finding.Finding, lines []string, n int) {
	if ig, ok := finding.IgnoreFor(lines, n, f.RuleID); ok {
		f.Tier = finding.TierSuppressed
		f.SuppressedReason = ig.Reason
		f.Evidence = append(f.Evidence, "suppressed: "+ig.Reason)
	}
}

func downgradeSecret(f *finding.Finding, path, line, val string) {
	if finding.TestPath(path) {
		f.Tier = finding.TierReview
		f.Confidence = finding.ConfidenceLow
		f.Reachability = finding.ReachTestOnly
		f.Severity = finding.SeverityLow
		f.Evidence = append(f.Evidence, "test/fixture path: "+path)
	}
	if reason := placeholderReason(val, line); reason != "" {
		f.Tier = finding.TierReview
		f.Confidence = finding.ConfidenceLow
		f.Severity = finding.SeverityLow
		f.Evidence = append(f.Evidence, reason)
	}
}

func placeholderReason(val, line string) string {
	u := strings.ToUpper(val)
	checks := []string{"EXAMPLE", "CHANGEME", "CHANGE_ME", "XXXX", "YOUR-KEY", "YOUR_KEY", "DUMMY", "PLACEHOLDER", "TODO", "SAMPLE", "FAKE", "TEST", "LOCAL", "SHADOW-SUITE", "REPLACE"}
	for _, p := range checks {
		if strings.Contains(u, p) {
			return "placeholder or non-production value (" + strings.ToLower(p) + ")"
		}
	}
	if strings.Contains(val, "${") || strings.Contains(val, "{{") || strings.HasPrefix(strings.TrimSpace(val), "$") {
		return "environment or template interpolation, not a literal secret"
	}
	lowLine := strings.ToLower(line)
	if strings.Contains(lowLine, "process.env") || strings.Contains(lowLine, "os.getenv") || strings.Contains(lowLine, "os.environ") {
		return "value is read from the environment"
	}
	if strings.Contains(val, "<") && strings.Contains(val, ">") {
		return "placeholder angle-bracket value"
	}
	if allSame(val) {
		return "repeated-character placeholder"
	}
	if isSequential(val) {
		return "sequential placeholder"
	}
	return ""
}

func skipPath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(p)
	if strings.Contains(p, "/node_modules/") || strings.HasPrefix(p, "node_modules/") {
		return true
	}
	switch base {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "go.sum", "poetry.lock", "npm-shrinkwrap.json":
		return true
	}
	if strings.HasSuffix(base, ".sum") || strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") {
		return true
	}
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".zip", ".gz", ".wasm"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func prefilterHit(line string) bool {
	low := strings.ToLower(line)
	for _, k := range prefilter {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func keywordHit(line string, keys []string) bool {
	if len(keys) == 0 {
		return true
	}
	for _, k := range keys {
		if strings.Contains(line, k) || strings.Contains(strings.ToLower(line), strings.ToLower(k)) {
			return true
		}
	}
	return false
}

// ScanText scans arbitrary text (used for git history diffs).
func ScanText(path string, text string) []finding.Finding {
	return ScanFile(path, []byte(text))
}

// Shannon returns Shannon entropy in bits per character.
func Shannon(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	for _, r := range s {
		freq[r]++
	}
	var h float64
	n := float64(len([]rune(s)))
	for _, c := range freq {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func formatEntropy(h float64) string {
	return strings.TrimRight(strings.TrimRight(fmtFloat(h), "0"), ".")
}

func fmtFloat(h float64) string {
	// two decimal places without importing fmt in the hot path signature noise
	n := int(h*100 + 0.5)
	return itoa(n/100) + "." + pad2(n%100)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func pad2(n int) string {
	if n < 10 {
		return "0" + itoa(n)
	}
	return itoa(n)
}

func allSame(s string) bool {
	if s == "" {
		return true
	}
	r0 := rune(s[0])
	for _, r := range s {
		if r != r0 {
			return false
		}
	}
	return true
}

func isSequential(s string) bool {
	if len(s) < 8 {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] != s[i-1]+1 {
			return false
		}
	}
	return true
}

func redact(line, secret string) string {
	if len(secret) <= 8 {
		return strings.ReplaceAll(line, secret, "********")
	}
	masked := secret[:4] + strings.Repeat("*", len(secret)-8) + secret[len(secret)-4:]
	return strings.ReplaceAll(line, secret, masked)
}

// LooksLikeSecret is exported for tests.
func LooksLikeSecret(s string) bool {
	return placeholderReason(s, s) == "" && Shannon(s) >= 3.7
}
