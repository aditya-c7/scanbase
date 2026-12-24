// Package jwtdecode finds jwt.decode used as if it verified the token.
package jwtdecode

import (
	"path"
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

var (
	reDecode = regexp.MustCompile(`(?:jwt|jsonwebtoken)\.decode\s*\(`)
	reVerify = regexp.MustCompile(`(?:jwt|jsonwebtoken)\.verify\s*\(`)
	reUse    = regexp.MustCompile(`(?i)(findUnique|findOne|findById|\.query\s*\(|role|tenant|userId|user_id|\.sub\b)`)
)

// Analyze reports decode() claims used for authorization or data access
// without a verify() of the same file.
func Analyze(rel string, src []byte) []finding.Finding {
	ext := strings.ToLower(path.Ext(rel))
	if ext != ".js" && ext != ".jsx" && ext != ".ts" && ext != ".tsx" && ext != ".mjs" && ext != ".cjs" && ext != ".py" {
		return nil
	}
	text := string(src)
	if !reDecode.MatchString(text) {
		return nil
	}
	if ext == ".py" && !pythonDecodeUnverified(text) {
		return nil
	}
	if ext != ".py" && reVerify.MatchString(text) {
		return nil
	}
	if !reUse.MatchString(text) {
		return nil
	}
	// kid/iss/exp-only reads are not auth decisions.
	if regexp.MustCompile(`(?i)decode\([^)]+\)[^\n]{0,80}\b(kid|iss|exp)\b`).MatchString(text) && !regexp.MustCompile(`(?i)\.sub\b|role|tenant`).MatchString(text) {
		return nil
	}
	loc := reDecode.FindStringIndex(text)
	line := 1 + strings.Count(text[:loc[0]], "\n")
	rule := "js.jwt-decode-as-auth"
	if ext == ".py" {
		rule = "py.jwt-decode-as-auth"
	}
	return []finding.Finding{{
		RuleID: rule, Title: "JWT decoded without signature verification",
		Description: "decode() reads claims an attacker can forge. Authorization and data access must use verify().",
		Severity:    finding.SeverityCritical, Confidence: finding.ConfidenceHigh, Tier: finding.TierConfirmed,
		Category: finding.CatJWT, CWE: "CWE-347", File: rel, Line: line,
		Snippet:     strings.TrimSpace(strings.Split(text, "\n")[line-1]),
		Evidence:    []string{"jwt.decode claims used without verify"},
		Remediation: "Verify the signature with a pinned algorithm before trusting claims.",
	}}
}

// pythonDecodeUnverified reports PyJWT decode calls that skip signature checks.
// jwt.decode(token, key, algorithms=[...]) verifies; a missing key or
// verify=False does not.
func pythonDecodeUnverified(text string) bool {
	if regexp.MustCompile(`(?i)jwt\.decode\s*\([^)]*verify\s*=\s*False`).MatchString(text) {
		return true
	}
	if regexp.MustCompile(`(?i)jwt\.decode\s*\([^)]*options\s*=\s*\{[^}]*verify[^}]*False`).MatchString(text) {
		return true
	}
	// One-argument decode reads claims without a key.
	return regexp.MustCompile(`jwt\.decode\s*\(\s*[^,\n)]+\s*\)`).MatchString(text)
}
