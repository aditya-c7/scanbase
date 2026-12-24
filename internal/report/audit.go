package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/aditya-c7/scanbase/internal/engine"
)

// Domain is a security area used in the executive breakdown.
type Domain string

const (
	DomainInjection    Domain = "Injection"
	DomainAuth         Domain = "Auth/Session"
	DomainCrypto       Domain = "Crypto/TLS"
	DomainConcurrency  Domain = "Concurrency/DoS"
	DomainSecrets      Domain = "Secrets"
	DomainDependencies Domain = "Dependencies/CVEs"
	DomainInfra        Domain = "Infra/Containers"
)

var domainOrder = []Domain{
	DomainInjection, DomainAuth, DomainCrypto, DomainConcurrency,
	DomainSecrets, DomainDependencies, DomainInfra,
}

// DomainScore is the risk contribution of one domain.
type DomainScore struct {
	Domain   Domain
	Risk     int
	Counts   map[engine.Severity]int
	Findings int
}

// OWASPBucket groups findings under an OWASP Top 10 (2021) category.
type OWASPBucket struct {
	ID       string
	Name     string
	Findings []engine.Finding
}

// RoadmapItem is one prioritized remediation step.
type RoadmapItem struct {
	Priority    int
	Wave        string
	Title       string
	BlastRadius string
	Effort      string
	Why         string
	RuleIDs     []string
	Count       int
	Severity    engine.Severity
}

// Audit is the executive pre-audit summary.
type Audit struct {
	Grade    string
	Residual int
	Risk     int
	GradeWhy string
	Counts   map[engine.Severity]int
	Domains  []DomainScore
	OWASP    []OWASPBucket
	Roadmap  []RoadmapItem
	Findings []engine.Finding
	Formula  string
}

// BuildAudit computes grade, domains, OWASP mapping, and the fix-first roadmap.
func BuildAudit(res engine.ScanResult) Audit {
	findings := enrich(res.Findings)
	graded := engine.GradeFindings(findings)
	risk := engine.RiskScore(graded)
	residual := 100 - risk
	if residual < 0 {
		residual = 0
	}
	counts := engine.Counts(graded)
	grade, why := gradeFrom(residual, counts)
	if res.IsIncomplete() {
		grade = ""
		why = "Scan incomplete: no grade is assigned until every input is examined."
	}
	return Audit{
		Grade:    grade,
		Residual: residual,
		Risk:     risk,
		GradeWhy: why,
		Counts:   counts,
		Domains:  scoreDomains(graded),
		OWASP:    groupOWASP(findings),
		Roadmap:  buildRoadmap(graded),
		Findings: findings,
		Formula:  "risk = min(100, 25×critical + 12×high + 5×medium + 2×low); residual = 100 − risk; A≥90, B≥75, C≥60, D≥40, else F. Advisories in development-only dependencies are not graded unless actively exploited or malicious. Any critical finding caps the grade at C; three or more criticals force F; any high finding caps the grade at B.",
	}
}

func gradeFrom(residual int, counts map[engine.Severity]int) (string, string) {
	grade := "F"
	switch {
	case residual >= 90:
		grade = "A"
	case residual >= 75:
		grade = "B"
	case residual >= 60:
		grade = "C"
	case residual >= 40:
		grade = "D"
	}
	why := fmt.Sprintf("residual score %d/100", residual)
	if counts[engine.SeverityCritical] >= 3 {
		return "F", why + "; three or more critical findings force grade F"
	}
	if counts[engine.SeverityCritical] > 0 && gradeRank(grade) > gradeRank("C") {
		grade = "C"
		why += "; a critical finding caps the grade at C"
	}
	if counts[engine.SeverityHigh] > 0 && gradeRank(grade) > gradeRank("B") {
		grade = "B"
		why += "; a high finding caps the grade at B"
	}
	return grade, why
}

func gradeRank(g string) int {
	switch g {
	case "A":
		return 5
	case "B":
		return 4
	case "C":
		return 3
	case "D":
		return 2
	default:
		return 1
	}
}

func enrich(fs []engine.Finding) []engine.Finding {
	out := make([]engine.Finding, len(fs))
	for i, f := range fs {
		if f.Standards.OWASP2025 != "" {
			f.OWASP = f.Standards.OWASP2025
		} else if f.OWASP == "" || strings.Contains(f.OWASP, "2021") {
			f.OWASP = owaspFor(f)
		}
		if f.CWE == "" {
			f.CWE = cweFor(f)
		}
		out[i] = f
	}
	return out
}

func domainOf(f engine.Finding) Domain {
	switch f.Category {
	case engine.CatSQLi, engine.CatCMDi, engine.CatXSS, engine.CatPath, engine.CatSSRF, engine.CatRedirect, engine.CatToxic:
		return DomainInjection
	case engine.CatCookie, engine.CatJWT:
		return DomainAuth
	case engine.CatCrypto:
		return DomainCrypto
	case engine.CatLeak, engine.CatDoS, engine.CatConcurrency, engine.CatError:
		return DomainConcurrency
	case engine.CatSecret:
		return DomainSecrets
	case engine.CatDependency, engine.CatSupply:
		return DomainDependencies
	case engine.CatDocker, engine.CatK8s:
		return DomainInfra
	}
	id := strings.ToLower(f.RuleID)
	switch {
	case strings.Contains(id, "sql") || strings.Contains(id, "eval") || strings.Contains(id, "exec") || strings.Contains(id, "pickle") || strings.Contains(id, "xss") || strings.Contains(id, "html"):
		return DomainInjection
	case strings.Contains(id, "jwt") || strings.Contains(id, "cookie") || strings.Contains(id, "cors"):
		return DomainAuth
	case strings.Contains(id, "tls") || strings.Contains(id, "crypto") || strings.Contains(id, "rand"):
		return DomainCrypto
	case strings.Contains(id, "secret") || strings.Contains(id, "akia") || strings.Contains(id, "entropy"):
		return DomainSecrets
	case strings.HasPrefix(id, "osv."):
		return DomainDependencies
	case strings.HasPrefix(id, "docker.") || strings.HasPrefix(id, "k8s."):
		return DomainInfra
	default:
		return DomainConcurrency
	}
}

func owaspFor(f engine.Finding) string {
	switch f.Category {
	case engine.CatPath, engine.CatRedirect:
		return "A01:2025-Broken Access Control"
	case engine.CatCrypto, engine.CatCookie, engine.CatSecret:
		return "A04:2025-Cryptographic Failures"
	case engine.CatSQLi, engine.CatCMDi, engine.CatXSS, engine.CatSSRF:
		return "A05:2025-Injection"
	case engine.CatJWT:
		return "A07:2025-Authentication Failures"
	case engine.CatDependency, engine.CatSupply:
		return "A03:2025-Software Supply Chain Failures"
	case engine.CatDocker, engine.CatK8s, engine.CatDoS:
		return "A02:2025-Security Misconfiguration"
	case engine.CatPolyglot:
		id := strings.ToLower(f.RuleID)
		if strings.Contains(id, "pickle") || strings.Contains(id, "yaml") || strings.Contains(id, "curl-pipe") {
			return "A08:2025-Software or Data Integrity Failures"
		}
		if strings.Contains(id, "eval") || strings.Contains(id, "exec") || strings.Contains(id, "sql") || strings.Contains(id, "child-process") || strings.Contains(id, "shell") {
			return "A05:2025-Injection"
		}
		return "A02:2025-Security Misconfiguration"
	default:
		return "A06:2025-Insecure Design"
	}
}

func cweFor(f engine.Finding) string {
	switch f.Category {
	case engine.CatSQLi:
		return "CWE-89"
	case engine.CatCMDi:
		return "CWE-78"
	case engine.CatPath:
		return "CWE-22"
	case engine.CatSSRF:
		return "CWE-918"
	case engine.CatXSS:
		return "CWE-79"
	case engine.CatSecret:
		return "CWE-798"
	case engine.CatCrypto:
		return "CWE-327"
	case engine.CatDependency:
		return "CWE-1395"
	default:
		return "CWE-693"
	}
}

func scoreDomains(fs []engine.Finding) []DomainScore {
	by := map[Domain][]engine.Finding{}
	for _, d := range domainOrder {
		by[d] = nil
	}
	for _, f := range fs {
		d := domainOf(f)
		by[d] = append(by[d], f)
	}
	out := make([]DomainScore, 0, len(domainOrder))
	for _, d := range domainOrder {
		group := by[d]
		out = append(out, DomainScore{
			Domain:   d,
			Risk:     engine.RiskScore(group),
			Counts:   engine.Counts(group),
			Findings: len(group),
		})
	}
	return out
}

var owaspCatalog = []struct{ ID, Name string }{
	{"A01:2025-Broken Access Control", "Broken Access Control"},
	{"A02:2025-Security Misconfiguration", "Security Misconfiguration"},
	{"A03:2025-Software Supply Chain Failures", "Software Supply Chain Failures"},
	{"A04:2025-Cryptographic Failures", "Cryptographic Failures"},
	{"A05:2025-Injection", "Injection"},
	{"A06:2025-Insecure Design", "Insecure Design"},
	{"A07:2025-Authentication Failures", "Authentication Failures"},
	{"A08:2025-Software or Data Integrity Failures", "Software or Data Integrity Failures"},
	{"A09:2025-Logging and Alerting Failures", "Logging and Alerting Failures"},
	{"A10:2025-Mishandling of Exceptional Conditions", "Mishandling of Exceptional Conditions"},
}

func groupOWASP(fs []engine.Finding) []OWASPBucket {
	idx := map[string]int{}
	out := make([]OWASPBucket, len(owaspCatalog))
	for i, c := range owaspCatalog {
		out[i] = OWASPBucket{ID: c.ID, Name: c.Name}
		idx[c.ID] = i
	}
	for _, f := range fs {
		id := f.OWASP
		if id == "" {
			id = owaspFor(f)
		}
		i, ok := idx[id]
		if !ok {
			// tolerate short forms like A03:2021-Injection already used by detectors
			for j, c := range owaspCatalog {
				if strings.HasPrefix(id, c.ID[:3]) {
					i = j
					ok = true
					break
				}
			}
		}
		if !ok {
			i = idx["A06:2025-Insecure Design"]
		}
		out[i].Findings = append(out[i].Findings, f)
	}
	return out
}

func buildRoadmap(fs []engine.Finding) []RoadmapItem {
	type bucket struct {
		key, wave, title, blast, effort, why string
		sev                                  engine.Severity
		rules                                map[string]bool
		n                                    int
		pri                                  int
	}
	order := []bucket{
		{key: "secrets", wave: "Fix First", title: "Rotate and purge leaked credentials", blast: "account takeover / cloud compromise", effort: "fast win", why: "A live secret in source or git history is immediately exploitable and does not require a code change on the attacker side.", sev: engine.SeverityCritical, pri: 1, rules: map[string]bool{}},
		{key: "inject", wave: "Fix First", title: "Close injection sinks (SQL, command, XSS, path, SSRF)", blast: "remote code execution / data breach", effort: "fast win", why: "Untrusted input reaching a sink is the highest blast-radius class: one request can dump the database or run commands.", sev: engine.SeverityCritical, pri: 2, rules: map[string]bool{}},
		{key: "auth", wave: "Fix First", title: "Repair auth, session, and token handling", blast: "session hijack / forged identity", effort: "fast win", why: "Unverified JWTs, hardcoded signing keys, and cookies without HttpOnly/Secure turn a single XSS or network hop into account takeover.", sev: engine.SeverityHigh, pri: 3, rules: map[string]bool{}},
		{key: "crypto", wave: "Next", title: "Replace weak crypto and restore TLS verification", blast: "traffic interception / token prediction", effort: "medium", why: "Skipped certificate checks and MD5/SHA-1/math-rand undermine every control built on top of them.", sev: engine.SeverityHigh, pri: 4, rules: map[string]bool{}},
		{key: "deps", wave: "Next", title: "Upgrade vulnerable dependencies", blast: "known CVE exploitation", effort: "fast win", why: "Published CVEs are scanned by attackers automatically; version bumps are usually the cheapest risk reduction.", sev: engine.SeverityHigh, pri: 5, rules: map[string]bool{}},
		{key: "infra", wave: "Next", title: "Harden containers and cluster privileges", blast: "host escape / lateral movement", effort: "medium", why: "Root containers, privileged pods, and curl-pipe-shell installs expand a single app bug into infrastructure compromise.", sev: engine.SeverityHigh, pri: 6, rules: map[string]bool{}},
		{key: "dos", wave: "Harden", title: "Bound timeouts, contexts, and goroutine lifetimes", blast: "availability / resource exhaustion", effort: "medium", why: "Missing HTTP timeouts and leaked goroutines are cheap to fix and stop Slowloris-style outages.", sev: engine.SeverityMedium, pri: 7, rules: map[string]bool{}},
	}
	index := map[string]int{}
	for i, b := range order {
		index[b.key] = i
	}
	for _, f := range fs {
		key := roadmapKey(f)
		i := index[key]
		order[i].n++
		order[i].rules[f.RuleID] = true
		if f.Severity.Rank() > order[i].sev.Rank() {
			order[i].sev = f.Severity
		}
	}
	var out []RoadmapItem
	for _, b := range order {
		if b.n == 0 {
			continue
		}
		var rules []string
		for r := range b.rules {
			rules = append(rules, r)
		}
		sort.Strings(rules)
		out = append(out, RoadmapItem{
			Priority:    b.pri,
			Wave:        b.wave,
			Title:       b.title,
			BlastRadius: b.blast,
			Effort:      b.effort,
			Why:         b.why,
			RuleIDs:     rules,
			Count:       b.n,
			Severity:    b.sev,
		})
	}
	return out
}

func roadmapKey(f engine.Finding) string {
	switch domainOf(f) {
	case DomainSecrets:
		return "secrets"
	case DomainInjection:
		return "inject"
	case DomainAuth:
		return "auth"
	case DomainCrypto:
		return "crypto"
	case DomainDependencies:
		return "deps"
	case DomainInfra:
		return "infra"
	default:
		return "dos"
	}
}
