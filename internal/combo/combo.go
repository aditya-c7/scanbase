package combo

import (
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
	"github.com/aditya-c7/faultline/internal/surface"
)

// Find correlates findings and exposure signals into toxic combinations.
func Find(fs []finding.Finding, surf surface.Report) []finding.Finding {
	var out []finding.Finding
	exposed := len(surf.Binds) > 0 || hasPublic(surf)
	var critCVE, secrets, inject, root, install, nonreg, weakJWT, authRoute []finding.Finding
	for _, f := range fs {
		if f.Tier == finding.TierSuppressed || f.Tier == finding.TierReview {
			continue
		}
		switch {
		case strings.HasPrefix(f.RuleID, "osv.") && (f.Severity == finding.SeverityCritical || f.Severity == finding.SeverityHigh) && f.Reachability != finding.ReachUnreachable:
			critCVE = append(critCVE, f)
		case f.Category == finding.CatSecret && f.Tier != finding.TierReview:
			secrets = append(secrets, f)
		case f.Category == finding.CatSQLi || f.Category == finding.CatCMDi || f.Category == finding.CatPath || f.Category == finding.CatSSRF || strings.Contains(f.RuleID, "eval") || strings.Contains(f.RuleID, "child-process"):
			inject = append(inject, f)
		case f.RuleID == "docker.missing-user" || strings.Contains(strings.ToLower(f.Snippet), "user root"):
			root = append(root, f)
		case f.RuleID == "supply.install-script" && (f.Severity == finding.SeverityHigh || f.Severity == finding.SeverityCritical):
			install = append(install, f)
		case f.RuleID == "supply.non-registry":
			nonreg = append(nonreg, f)
		case f.Category == finding.CatJWT || strings.Contains(strings.ToLower(f.Title), "jwt") || strings.Contains(f.RuleID, "jwt"):
			weakJWT = append(weakJWT, f)
		}
	}
	for _, e := range surf.Unauth {
		if strings.Contains(strings.ToLower(e.Detail), "login") || strings.Contains(strings.ToLower(e.Detail), "auth") || strings.Contains(strings.ToLower(e.Detail), "session") {
			authRoute = append(authRoute, finding.Finding{File: e.File, Line: e.Line, Title: e.Detail})
		}
	}

	if exposed && len(critCVE) > 0 {
		out = append(out, toxic("combo.exposed-cve", "public exposure plus reachable critical/high CVE",
			"A service exposed on a public interface also depends on a reachable critical or high vulnerability.",
			critCVE[0], []string{"public bind or exposed listener", critCVE[0].RuleID + " " + critCVE[0].Title}))
	}
	if exposed && len(secrets) > 0 {
		out = append(out, toxic("combo.exposed-secret", "public exposure plus confirmed secret",
			"A hardcoded secret is present in a project that also exposes a public listener.",
			secrets[0], []string{"public exposure", "secret " + secrets[0].RuleID + " at " + secrets[0].File}))
	}
	if len(surf.Unauth) > 0 && len(inject) > 0 {
		for _, inj := range inject {
			if surface.Hotspot(surf, inj.File, inj.Line) || sameFileUnauth(surf, inj.File) {
				out = append(out, toxic("combo.unauth-injection", "unauthenticated route plus injection",
					"An injection, path traversal, or SSRF sink sits on a file that registers an unauthenticated route.",
					inj, []string{"unauthenticated entry in " + inj.File, inj.RuleID}))
				break
			}
		}
	}
	exposedPort := exposed || hasDockerExpose(fs)
	if len(root) > 0 && len(critCVE) > 0 && exposedPort {
		out = append(out, toxic("combo.root-cve-port", "root container plus critical CVE plus exposed port",
			"The container runs as root, publishes a port, and carries a reachable critical or high CVE.",
			critCVE[0], []string{"container runs as root", "exposed port", critCVE[0].Title}))
	}
	if len(install) > 0 && len(nonreg) > 0 {
		out = append(out, toxic("combo.install-unpinned", "install script plus non-registry dependency",
			"An install script with network or shell capability is combined with a non-registry or unpinned dependency.",
			install[0], []string{install[0].Title, nonreg[0].Title}))
	}
	if len(weakJWT) > 0 && (len(authRoute) > 0 || hasAuthRoute(surf)) {
		out = append(out, toxic("combo.weak-jwt-auth", "weak JWT or session secret plus public auth route",
			"Authentication material is weak or hardcoded and a public auth route is exposed.",
			weakJWT[0], []string{weakJWT[0].RuleID, "public auth route"}))
	}
	return out
}

func toxic(rule, title, desc string, anchor finding.Finding, evidence []string) finding.Finding {
	return finding.Finding{
		RuleID: rule, Title: title, Description: desc,
		Severity: finding.SeverityCritical, Confidence: finding.ConfidenceHigh,
		Category: finding.CatToxic, CWE: "CWE-1395",
		File: anchor.File, Line: anchor.Line, Snippet: anchor.Snippet,
		Evidence: evidence, Reachability: finding.ReachReachable,
		Remediation: "Break the combination: remove public exposure, patch the dependency, or eliminate the secret or sink.",
	}
}

func hasPublic(s surface.Report) bool {
	for _, e := range s.Entries {
		if e.Public {
			return true
		}
	}
	return false
}

func sameFileUnauth(s surface.Report, file string) bool {
	for _, e := range s.Unauth {
		if e.File == file {
			return true
		}
	}
	return false
}

func hasDockerExpose(fs []finding.Finding) bool {
	for _, f := range fs {
		if strings.Contains(strings.ToLower(f.Snippet), "expose") || f.RuleID == "docker.missing-user" {
			return true
		}
	}
	return false
}

func hasAuthRoute(s surface.Report) bool {
	for _, e := range s.Entries {
		d := strings.ToLower(e.Detail)
		if strings.Contains(d, "login") || strings.Contains(d, "/auth") || strings.Contains(d, "session") {
			return true
		}
	}
	return false
}
