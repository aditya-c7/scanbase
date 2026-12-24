// Package secrets finds hard-coded credentials with provider rules, token
// checksums and a filtered entropy check.
package secrets

import (
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/lex"
)

// Match pairs a finding with the raw value. The value must never be printed or
// stored on the finding; it exists for history comparison and verification.
type Match struct {
	Finding finding.Finding
	Value   string
}

var (
	// identifier (optionally quoted), separator, quoted value
	assignRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-]*)["']?\s*(?::=|[:=])\s*(?:"([^"]{8,})"|'([^']{8,})'|\x60([^\x60]{8,})\x60)`)
	// KEY=value in env style files
	envRe     = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]*)\s*[=:]\s*([^\s"'#]{12,})\s*(?:#.*)?$`)
	rePEMHead = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	rePEMBody = regexp.MustCompile(`[A-Za-z0-9+/]{32,}`)
)

var assignHints = []string{"secret", "token", "passw", "pwd", "auth", "credential", "key"}

func isEnvLike(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch filepath.Ext(base) {
	case ".env", ".properties", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml":
		return true
	}
	return strings.HasPrefix(base, ".env")
}

// ScanFile looks for credentials in one file.
func ScanFile(path string, src []byte) []finding.Finding {
	ms := ScanMatches(path, src)
	var fs []finding.Finding
	for _, m := range ms {
		fs = append(fs, m.Finding)
	}
	return fs
}

// ScanText scans arbitrary text.
func ScanText(path string, text string) []finding.Finding {
	return ScanFile(path, []byte(text))
}

// ScanMatches is ScanFile that also returns the matched values.
func ScanMatches(path string, src []byte) []Match {
	return scanMatches(path, src, true)
}

func scanMatches(path string, src []byte, decode bool) []Match {
	if skipPath(path) {
		return nil
	}
	lines := finding.Lines(src)
	whole := strings.ToLower(string(src))
	var out []Match
	var lineStarts []int
	var mask []byte
	joined := ""
	// note records whether the value sits in a comment, without dropping it.
	note := func(n int, value string) string {
		var lang lex.Lang
		switch strings.ToLower(filepath.Ext(path)) {
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			lang = lex.LangJS
		case ".py":
			lang = lex.LangPython
		case ".go":
			lang = lex.LangGo
		default:
			return ""
		}
		if mask == nil {
			joined = strings.Join(lines, "\n")
			mask = lex.CodeMask(lang, []byte(joined))
			off := 0
			for _, l := range lines {
				lineStarts = append(lineStarts, off)
				off += len(l) + 1
			}
		}
		i := strings.Index(lines[n-1], value)
		if i < 0 {
			return ""
		}
		tokens := lex.Lex(lang, []byte(joined))
		switch lex.KindAt(tokens, lineStarts[n-1]+i) {
		case lex.LineComment, lex.BlockComment:
			return "value is inside a comment"
		}
		return ""
	}
	add := func(n int, rid, title, cwe string, v verdict, value string, evidence ...string) {
		line := lines[n-1]
		f := finding.Finding{
			RuleID:      rid,
			Title:       title,
			Description: "A credential-shaped value was found in source. Rotate it if it is real and purge it from git history.",
			Severity:    v.severity,
			Confidence:  v.confidence,
			Category:    finding.CatSecret,
			CWE:         cwe,
			File:        path,
			Line:        n,
			Snippet:     redact(strings.TrimSpace(line), value),
			Remediation: "Revoke the credential, remove it from the repo, and load secrets from a vault or environment at runtime.",
			Evidence:    evidence,
		}
		if v.review {
			f.Tier, f.Confidence = finding.TierReview, finding.ConfidenceLow
		}
		if v.note != "" {
			f.Evidence = append(f.Evidence, v.note)
		}
		downgradeSecret(&f, path, line, value)
		confirmGate(&f, path, value)
		if c := note(n, value); c != "" {
			f.Evidence = append(f.Evidence, c)
		}
		applyIgnore(&f, lines, n)
		out = append(out, Match{f, value})
	}

	for i, line := range lines {
		n := i + 1
		low := strings.ToLower(line)
		var taken []string
		for _, r := range rules {
			if !containsAny(low, r.keywords) || (r.context != "" && !strings.Contains(whole, r.context)) {
				continue
			}
			for _, m := range r.re.FindAllStringSubmatch(line, 8) {
				full, value := m[0], m[len(m)-1]
				if r.id == "secret.db-url" {
					value = m[0]
				}
				if overlaps(taken, value) || (r.minEntropy > 0 && Shannon(value) < r.minEntropy) {
					continue
				}
				v := verdict{severity: r.sev, confidence: finding.ConfidenceHigh}
				if r.check != nil && !r.check(full, &v) {
					continue
				}
				taken = append(taken, value)
				add(n, r.id, r.title, r.cwe, v, value, "matched "+r.id)
			}
		}
		if rePEMHead.MatchString(line) {
			head := rePEMHead.FindString(line)
			// The body is on the following lines, or escaped on the same line.
			body := line[strings.Index(line, head)+len(head):]
			value := head
			for j := i + 1; j < len(lines) && j <= i+60 && !strings.Contains(body, "-----END"); j++ {
				body += " " + strings.TrimSpace(lines[j])
			}
			v := verdict{severity: finding.SeverityCritical, confidence: finding.ConfidenceHigh}
			if k := rePEMBody.FindString(body); k != "" {
				value = head
			} else {
				v = verdict{severity: finding.SeverityLow, confidence: finding.ConfidenceLow, review: true, note: "header without a key body"}
			}
			f := len(out)
			add(n, "secret.pem", "PEM private key block", "CWE-321", v, value, "matched secret.pem")
			out[f].Value = head + " " + rePEMBody.FindString(body)
			out[f].Finding.Snippet = head
		}
		if genericSkip(path) || !containsAny(low, assignHints) || len(line) > 4000 {
			continue
		}
		matches := assignRe.FindAllStringSubmatch(line, 8)
		if len(matches) == 0 && isEnvLike(path) {
			if m := envRe.FindStringSubmatch(line); m != nil {
				matches = [][]string{{m[0], m[1], m[2], "", ""}}
			}
		}
		for _, m := range matches {
			kw := keywordSegment(m[1])
			val := m[2] + m[3] + m[4]
			if kw == "" || len(val) < 16 || len(val) > 256 || overlaps(taken, val) {
				continue
			}
			h := Shannon(val)
			placeholder := placeholderReason(val, line)
			// Placeholders made of words stay visible for review; URLs, bot names
			// and other known non-secrets are dropped either way.
			if why := notASecret(val); why != "" && !(placeholder != "" && why == "words or identifier") {
				continue
			}
			if placeholder == "" {
				if charClasses(val) < 2 {
					continue
				}
				if reHex.MatchString(val) {
					if len(val) < 32 || !(strings.Contains(kw, "secret") || strings.Contains(kw, "pass") || strings.Contains(kw, "key")) {
						continue
					}
					if h < 3.2 {
						continue
					}
				} else if h < 3.5 {
					continue
				}
			} else if h < 3.7 {
				continue
			}
			taken = append(taken, val)
			v := verdict{severity: finding.SeverityHigh, confidence: finding.ConfidenceMedium}
			if isDocs(path) {
				v = verdict{severity: finding.SeverityLow, confidence: finding.ConfidenceLow, review: true, note: "documentation example"}
			}
			add(n, "secret.entropy", "high-entropy secret assignment", "CWE-798", v,
				val, "assignment to "+kw+" identifier, entropy "+strconv.FormatFloat(h, 'f', 2, 64))
		}
	}
	if decode {
		out = append(out, decodePass(path, lines, out)...)
	}
	return out
}

func containsAny(s string, keys []string) bool {
	for _, k := range keys {
		if strings.Contains(s, k) {
			return true
		}
	}
	return len(keys) == 0
}

func overlaps(taken []string, v string) bool {
	for _, t := range taken {
		if strings.Contains(t, v) || strings.Contains(v, t) {
			return true
		}
	}
	return false
}

func applyIgnore(f *finding.Finding, lines []string, n int) {
	if ig, ok := finding.IgnoreFor(lines, n, f.RuleID); ok {
		f.Tier = finding.TierSuppressed
		f.SuppressedReason = ig.Reason
		f.Evidence = append(f.Evidence, "suppressed: "+ig.Reason)
	}
}

func fixturePath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	for _, s := range []string{"/testdata/", "/examples/", "/example/", "/integration/", "/cmd/generate/", "/rules/", "/fixtures/"} {
		if strings.Contains(p, s) || strings.HasPrefix(p, strings.TrimPrefix(s, "/")) {
			return true
		}
	}
	return finding.TestPath(path)
}

func confirmGate(f *finding.Finding, path, val string) {
	if f.Tier == finding.TierReview || f.Tier == finding.TierSuppressed {
		return
	}
	if fixturePath(path) {
		f.Tier = finding.TierReview
		f.Confidence = finding.ConfidenceLow
		f.Evidence = append(f.Evidence, "fixture or sample path")
		return
	}
	confirmed := f.Verification == VerifyLive || ValidChecksum(val) || (f.RuleID == "secret.pem" && !fixturePath(path))
	if strings.Contains(strings.Join(f.Evidence, " "), "checksum is valid") {
		confirmed = true
	}
	if !confirmed && f.RuleID != "secret.pem" {
		f.Confidence = finding.ConfidenceMedium
		f.Tier = finding.TierLikely
		f.Evidence = append(f.Evidence, "not confirmed: checksum or live verification missing")
	}
}

func downgradeSecret(f *finding.Finding, path, line, val string) {
	if finding.TestPath(path) || fixturePath(path) {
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

var placeholderWords = []string{"EXAMPLE", "CHANGEME", "CHANGE_ME", "CHANGE-ME", "XXXX", "YOUR-KEY", "YOUR_KEY", "YOUR-", "DUMMY", "PLACEHOLDER", "TODO", "SAMPLE", "FAKE", "TEST-", "TEST_KEY", "LOCALHOST", "SHADOW-SUITE", "REPLACE"}

func placeholderReason(val, line string) string {
	u := strings.ToUpper(val)
	// Provider keys such as sk_test_ are judged by their own rule.
	if !strings.HasPrefix(u, "SK_") && !strings.HasPrefix(u, "RK_") {
		for _, p := range placeholderWords {
			// URLs legitimately point at localhost.
			if strings.Contains(u, p) && !(p == "LOCALHOST" && strings.Contains(u, "://")) {
				return "placeholder or non-production value (" + strings.ToLower(p) + ")"
			}
		}
	}
	if strings.Contains(val, "${") || strings.Contains(val, "{{") || strings.HasPrefix(strings.TrimSpace(val), "$") {
		return "environment or template interpolation, not a literal secret"
	}
	low := strings.ToLower(line)
	if i := strings.Index(line, val); i >= 0 {
		before := low[:i]
		if strings.HasSuffix(strings.TrimRight(before, `"' ([`), "getenv") || strings.HasSuffix(before, "process.env[\"") || strings.HasSuffix(before, "os.environ[\"") {
			return "value is read from the environment"
		}
	}
	if strings.Contains(val, "<") && strings.Contains(val, ">") {
		return "placeholder angle-bracket value"
	}
	if strings.Contains(val, "****") {
		return "masked value"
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
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "go.sum", "poetry.lock",
		"npm-shrinkwrap.json", "uv.lock", "pipfile.lock", "cargo.lock", "gemfile.lock", "composer.lock":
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

// Shannon returns Shannon entropy in bits per character.
func Shannon(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	var order []rune
	for _, r := range s {
		if freq[r] == 0 {
			order = append(order, r)
		}
		freq[r]++
	}
	var h float64
	n := float64(len([]rune(s)))
	for _, r := range order {
		p := float64(freq[r]) / n
		h -= p * math.Log2(p)
	}
	return h
}

func allSame(s string) bool {
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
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
	masked := secret[:4] + strings.Repeat("*", min(len(secret)-8, 40)) + secret[len(secret)-4:]
	return strings.ReplaceAll(line, secret, masked)
}

// LooksLikeSecret is exported for tests.
func LooksLikeSecret(s string) bool {
	return placeholderReason(s, s) == "" && notASecret(s) == "" && Shannon(s) >= 3.5
}
