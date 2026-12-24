package finding

import (
	"path/filepath"
	"strings"
)

// ScorePriority computes a Snyk-style 0-1000 priority.
func ScorePriority(f Finding, exposed bool, toxic bool) int {
	base := 60
	switch f.Severity {
	case SeverityCritical:
		base = 400
	case SeverityHigh:
		base = 280
	case SeverityMedium:
		base = 160
	}
	conf := 30
	switch f.Confidence {
	case ConfidenceHigh:
		conf = 150
	case ConfidenceMedium:
		conf = 90
	}
	reach := 120
	switch f.Reachability {
	case ReachReachable:
		reach = 200
	case ReachUnreachable:
		reach = 20
	case ReachDevOnly:
		reach = 40
	case ReachTestOnly:
		reach = 30
	}
	score := base + conf + reach
	if exposed {
		score += 80
	}
	if toxic || f.Category == CatToxic {
		score += 150
	}
	if score > 1000 {
		return 1000
	}
	return score
}

// AssignTier sets tier from confidence, reachability, and context already recorded on the finding.
func AssignTier(f *Finding) {
	if f.Tier == TierSuppressed || f.Tier == TierReview {
		if f.Confidence == "" {
			f.Confidence = ConfidenceLow
		}
		if f.Reachability == "" {
			f.Reachability = ReachPotentially
		}
		return
	}
	if f.Confidence == "" {
		f.Confidence = ConfidenceHigh
	}
	if f.Reachability == "" {
		f.Reachability = ReachPotentially
	}
	switch {
	case f.Confidence == ConfidenceLow || f.Reachability == ReachTestOnly:
		f.Tier = TierReview
	case codeRule(f.RuleID) && proofTier(f) != TierConfirmed:
		f.Tier = proofTier(f)
	case f.Confidence == ConfidenceHigh && (f.Reachability == ReachReachable || f.Reachability == ReachPotentially):
		f.Tier = TierConfirmed
	default:
		f.Tier = TierLikely
	}
}

// MapStandards fills OWASP 2025, CWE, and ASVS when missing.
func MapStandards(f *Finding) {
	if f.CWE == "" {
		f.CWE = f.Standards.CWE
	}
	owasp := owasp2025(f)
	if f.Standards.OWASP2025 == "" {
		f.Standards.OWASP2025 = owasp
	}
	if f.Standards.CWE == "" {
		f.Standards.CWE = f.CWE
	}
	if f.Standards.ASVS == "" {
		f.Standards.ASVS = asvsFor(f)
	}
	if f.OWASP == "" {
		f.OWASP = f.Standards.OWASP2025
	}
}

func owasp2025(f *Finding) string {
	// Integrity and supply-chain rules inside config categories.
	switch f.RuleID {
	case "gha.unpinned-action", "gha.unpinned-image", "gha.known-compromised-action", "docker.latest-tag", "k8s.latest-tag":
		return "A03:2025-Software Supply Chain Failures"
	case "gha.pwn-request-checkout", "gha.unsafe-pr-checkout-optout", "gha.workflow-run-artifact", "gha.curl-pipe-shell", "docker.remote-pipe-shell", "docker.add-remote", "web.webhook-no-verify":
		return "A08:2025-Software or Data Integrity Failures"
	case "gha.expression-injection", "gha.github-env-injection":
		return "A05:2025-Injection"
	case "k8s.rbac-wildcard", "tf.iam-wildcard", "tf.s3-public-acl", "tf.s3-policy-public", "tf.gcs-public", "web.supabase-rls-missing", "web.firebase-open-rules", "web.supabase-service-role-client":
		return "A01:2025-Broken Access Control"
	}
	switch f.CWE {
	case "CWE-918", "CWE-601", "CWE-22":
		return "A01:2025-Broken Access Control"
	case "CWE-502":
		return "A08:2025-Software or Data Integrity Failures"
	}
	switch f.Category {
	case CatCICD, CatIaC, CatCompose, CatWebConfig, CatK8s:
		return "A02:2025-Security Misconfiguration"
	case CatPath, CatRedirect:
		return "A01:2025-Broken Access Control"
	case CatDocker, CatDoS, CatCookie:
		return "A02:2025-Security Misconfiguration"
	case CatSupply, CatDependency:
		return "A03:2025-Software Supply Chain Failures"
	case CatCrypto, CatSecret:
		return "A04:2025-Cryptographic Failures"
	case CatSQLi, CatCMDi, CatXSS, CatSSRF, CatPolyglot:
		return "A05:2025-Injection"
	case CatJWT:
		return "A07:2025-Authentication Failures"
	case CatLeak, CatConcurrency, CatError:
		return "A10:2025-Mishandling of Exceptional Conditions"
	case CatToxic:
		return "A06:2025-Insecure Design"
	}
	id := strings.ToLower(f.RuleID)
	switch {
	case strings.Contains(id, "pickle") || strings.Contains(id, "yaml") || strings.Contains(id, "curl-pipe"):
		return "A08:2025-Software or Data Integrity Failures"
	case strings.HasPrefix(id, "supply.") || strings.HasPrefix(id, "osv."):
		return "A03:2025-Software Supply Chain Failures"
	case strings.HasPrefix(id, "secret."):
		return "A04:2025-Cryptographic Failures"
	default:
		return "A06:2025-Insecure Design"
	}
}

func asvsFor(f *Finding) string {
	switch f.Category {
	case CatSQLi, CatCMDi, CatXSS:
		return "V5"
	case CatSecret, CatCrypto, CatJWT:
		return "V6"
	case CatPath, CatRedirect:
		return "V4"
	case CatDependency, CatSupply:
		return "V14"
	default:
		return "V1"
	}
}

// TestPath reports fixture/test locations that should be reviewed, not treated as production.
func TestPath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(p)
	if strings.Contains(p, "/test/") || strings.Contains(p, "/tests/") || strings.Contains(p, "/__tests__/") ||
		strings.Contains(p, "/fixtures/") || strings.Contains(p, "/mocks/") || strings.Contains(p, "/e2e/") ||
		strings.HasPrefix(p, "test/") || strings.HasPrefix(p, "tests/") || strings.HasPrefix(p, "fixtures/") {
		return true
	}
	if strings.HasPrefix(base, "test-") || strings.Contains(base, "_test.") || strings.Contains(base, ".spec.") || strings.Contains(base, ".test.") {
		return true
	}
	if strings.HasPrefix(p, "scripts/test-") {
		return true
	}
	return false
}

// EnrichSymbol guesses an enclosing symbol from a snippet line.
func EnrichSymbol(lines []string, line int) string {
	for i := line - 1; i >= 0 && i >= line-40; i-- {
		if i >= len(lines) {
			continue
		}
		s := strings.TrimSpace(lines[i])
		for _, prefix := range []string{"func ", "function ", "def ", "async function ", "export function ", "export async function "} {
			if strings.HasPrefix(s, prefix) {
				rest := strings.TrimPrefix(s, prefix)
				name := rest
				if j := strings.IndexAny(rest, "( <"); j >= 0 {
					name = rest[:j]
				}
				return strings.TrimSpace(name)
			}
		}
	}
	return ""
}
