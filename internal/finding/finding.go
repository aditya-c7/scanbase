package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Severity is the impact ranking of a finding.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rank returns a numeric order (higher = worse).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// ParseSeverity parses a severity string.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return SeverityLow, nil
	case "medium", "med":
		return SeverityMedium, nil
	case "high":
		return SeverityHigh, nil
	case "critical", "crit":
		return SeverityCritical, nil
	case "":
		return "", nil
	default:
		return "", fmt.Errorf("unknown severity %q", s)
	}
}

// Confidence is how sure the detector is.
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Category groups findings for filtering.
type Category string

const (
	CatSQLi        Category = "sqli"
	CatCMDi        Category = "cmdi"
	CatPath        Category = "path-traversal"
	CatSSRF        Category = "ssrf"
	CatXSS         Category = "xss"
	CatLeak        Category = "resource-leak"
	CatDoS         Category = "dos"
	CatCrypto      Category = "crypto"
	CatError       Category = "unchecked-error"
	CatSecret      Category = "secret"
	CatDependency  Category = "dependency"
	CatPolyglot    Category = "polyglot"
	CatDocker      Category = "docker"
	CatK8s         Category = "k8s"
	CatConcurrency Category = "concurrency"
	CatRedirect    Category = "open-redirect"
	CatCookie      Category = "cookie"
	CatJWT         Category = "jwt"
	CatSupply      Category = "supply-chain"
	CatToxic       Category = "toxic-combination"
	CatSurface     Category = "attack-surface"
	CatCICD        Category = "ci-cd"
	CatIaC         Category = "iac"
	CatCompose     Category = "compose"
	CatWebConfig   Category = "web-config"
)

// TraceKind labels a taint-trace step.
type TraceKind string

const (
	TraceSource      TraceKind = "source"
	TracePropagation TraceKind = "propagation"
	TraceSink        TraceKind = "sink"
	TraceSanitize    TraceKind = "sanitize"
)

// TraceStep is one hop in a Source → Propagation → Sink chain.
type TraceStep struct {
	File    string    `json:"file"`
	Line    int       `json:"line"`
	Column  int       `json:"column,omitempty"`
	Kind    TraceKind `json:"kind"`
	Code    string    `json:"code"`
	Message string    `json:"message"`
}

// Tier is the audit disposition of a finding.
type Tier string

const (
	TierConfirmed  Tier = "confirmed"
	TierLikely     Tier = "likely"
	TierReview     Tier = "review"
	TierSuppressed Tier = "suppressed"
)

// Reachability describes whether a finding can be exercised.
type Reachability string

const (
	ReachReachable   Reachability = "reachable"
	ReachPotentially Reachability = "potentially"
	ReachUnreachable Reachability = "unreachable"
	ReachDevOnly     Reachability = "dev-only"
	ReachTestOnly    Reachability = "test-only"
)

// Standards maps a finding onto audit frameworks.
type Standards struct {
	OWASP2025 string `json:"owasp2025,omitempty"`
	CWE       string `json:"cwe,omitempty"`
	ASVS      string `json:"asvs,omitempty"`
}

// Finding is a single reported issue.
type Finding struct {
	RuleID      string      `json:"rule_id"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Severity    Severity    `json:"severity"`
	Confidence  Confidence  `json:"confidence"`
	Category    Category    `json:"category"`
	CWE         string      `json:"cwe,omitempty"`
	OWASP       string      `json:"owasp,omitempty"`
	File        string      `json:"file"`
	Line        int         `json:"line"`
	Column      int         `json:"column,omitempty"`
	EndLine     int         `json:"end_line,omitempty"`
	Snippet     string      `json:"snippet,omitempty"`
	Trace       []TraceStep `json:"trace,omitempty"`
	Remediation string      `json:"remediation,omitempty"`
	FixSnippet  string      `json:"fix_snippet,omitempty"`
	Fingerprint string      `json:"fingerprint,omitempty"`

	Tier             Tier         `json:"tier,omitempty"`
	Reachability     Reachability `json:"reachability,omitempty"`
	Evidence         []string     `json:"evidence,omitempty"`
	Priority         int          `json:"priority,omitempty"`
	Standards        Standards    `json:"standards,omitempty"`
	EnclosingSymbol  string       `json:"enclosing_symbol,omitempty"`
	FixDiff          string       `json:"fix_diff,omitempty"`
	VerifyCommand    string       `json:"verify_command,omitempty"`
	SuppressedReason string       `json:"suppressed_reason,omitempty"`
	FirstSeen        string       `json:"first_seen,omitempty"`
	LastSeen         string       `json:"last_seen,omitempty"`
	Dev              bool         `json:"dev,omitempty"`

	// Flow is the dataflow or configuration proof behind a code finding.
	Flow *FlowEvidence `json:"flow,omitempty"`

	// Dependency risk context (osv findings).
	CVSS        float64  `json:"cvss,omitempty"`
	CVEs        []string `json:"cves,omitempty"`
	EPSS        *float64 `json:"epss,omitempty"`
	KEV         bool     `json:"kev,omitempty"`
	Ransomware  bool     `json:"ransomware,omitempty"`
	Malicious   bool     `json:"malicious,omitempty"`
	Direct      bool     `json:"direct,omitempty"`
	Scope       string   `json:"scope,omitempty"`
	DepPath     []string `json:"dep_path,omitempty"`
	VulnImports []string `json:"vuln_imports,omitempty"`

	// Secret context. SecretStatus is "active" or "historical"; Verification is
	// "live", "invalid", "unknown" or "unsupported" (only with --verify-secrets).
	SecretStatus string `json:"secret_status,omitempty"`
	Verification string `json:"verification,omitempty"`
}

// Key uniquely identifies a finding for sorting and dedup.
func (f Finding) Key() string {
	return fmt.Sprintf("%s:%s:%d:%d:%s", f.File, f.RuleID, f.Line, f.Column, f.Title)
}

// StableFingerprint hashes rule + path + snippet + enclosing symbol so baselines survive line moves.
func StableFingerprint(f Finding) string {
	snip := strings.Join(strings.Fields(f.Snippet), " ")
	sum := sha256.Sum256([]byte(f.RuleID + "|" + filepath.ToSlash(f.File) + "|" + snip + "|" + f.EnclosingSymbol))
	return hex.EncodeToString(sum[:12])
}

// CountsTowardGrade reports whether a finding affects the A–F grade.
// Advisories in development-only dependencies are listed but do not lower the
// grade unless they are known to be exploited or the package is malicious.
func (f Finding) CountsTowardGrade() bool {
	devDep := f.Category == CatDependency && (f.Reachability == ReachDevOnly || f.Reachability == ReachTestOnly)
	if devDep && !f.KEV && !f.Malicious {
		return false
	}
	return f.Tier == TierConfirmed || f.Tier == TierLikely || f.Tier == ""
}

// ActiveFindings drops review and suppressed items.
func ActiveFindings(fs []Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if f.Tier == TierReview || f.Tier == TierSuppressed {
			continue
		}
		out = append(out, f)
	}
	return out
}

// FailFindings are confirmed findings that can fail CI.
func FailFindings(fs []Finding, includeUnreachable bool) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if f.Tier != TierConfirmed && f.Tier != "" {
			continue
		}
		if !includeUnreachable && (f.Reachability == ReachUnreachable || f.Reachability == ReachTestOnly) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// AssignFingerprints fills empty Fingerprint fields and keeps them unique.
// Identical findings in one file are told apart by their order of appearance,
// so a new copy of an accepted issue is not hidden by a baseline.
func AssignFingerprints(fs []Finding) {
	groups := map[string][]int{}
	for i := range fs {
		if fs[i].Fingerprint == "" {
			fs[i].Fingerprint = StableFingerprint(fs[i])
		}
		groups[fs[i].Fingerprint] = append(groups[fs[i].Fingerprint], i)
	}
	for fp, idx := range groups {
		if len(idx) < 2 {
			continue
		}
		sort.SliceStable(idx, func(i, j int) bool {
			a, b := fs[idx[i]], fs[idx[j]]
			if a.File != b.File {
				return a.File < b.File
			}
			if a.Line != b.Line {
				return a.Line < b.Line
			}
			if a.Column != b.Column {
				return a.Column < b.Column
			}
			return a.Title < b.Title
		})
		for n, i := range idx[1:] {
			sum := sha256.Sum256([]byte(fp + "#" + strconv.Itoa(n+2)))
			fs[i].Fingerprint = hex.EncodeToString(sum[:12])
		}
	}
}

// SortFindings orders by priority desc, then severity, then file, then line.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Priority != fs[j].Priority {
			return fs[i].Priority > fs[j].Priority
		}
		if fs[i].Severity.Rank() != fs[j].Severity.Rank() {
			return fs[i].Severity.Rank() > fs[j].Severity.Rank()
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		if fs[i].Line != fs[j].Line {
			return fs[i].Line < fs[j].Line
		}
		return fs[i].RuleID < fs[j].RuleID
	})
}

// Dedup removes identical findings.
func Dedup(fs []Finding) []Finding {
	seen := make(map[string]struct{}, len(fs))
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		k := f.Key()
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, f)
	}
	return out
}

// Relativize rewrites finding paths relative to root when possible.
func Relativize(fs []Finding, root string) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	for i := range fs {
		if rel, err := filepath.Rel(absRoot, fs[i].File); err == nil && !strings.HasPrefix(rel, "..") {
			fs[i].File = rel
		}
		for j := range fs[i].Trace {
			if rel, err := filepath.Rel(absRoot, fs[i].Trace[j].File); err == nil && !strings.HasPrefix(rel, "..") {
				fs[i].Trace[j].File = rel
			}
		}
	}
}

// FilterSeverity keeps findings at or above min.
func FilterSeverity(fs []Finding, min Severity) []Finding {
	if min == "" {
		return fs
	}
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if f.Severity.Rank() >= min.Rank() {
			out = append(out, f)
		}
	}
	return out
}

// MeetsFailOn reports whether any confirmed finding is at or above the fail-on threshold.
func MeetsFailOn(fs []Finding, failOn Severity) bool {
	if failOn == "" {
		return false
	}
	for _, f := range FailFindings(fs, false) {
		if f.Severity.Rank() >= failOn.Rank() {
			return true
		}
	}
	return false
}

// GradeFindings returns findings that affect the A–F grade.
func GradeFindings(fs []Finding) []Finding {
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		if f.CountsTowardGrade() {
			out = append(out, f)
		}
	}
	return out
}

// RiskScore is a 0-100 score from finding severities.
func RiskScore(fs []Finding) int {
	if len(fs) == 0 {
		return 0
	}
	score := 0
	for _, f := range fs {
		switch f.Severity {
		case SeverityCritical:
			score += 25
		case SeverityHigh:
			score += 12
		case SeverityMedium:
			score += 5
		case SeverityLow:
			score += 2
		}
	}
	if score > 100 {
		return 100
	}
	return score
}

// Counts returns per-severity totals.
func Counts(fs []Finding) map[Severity]int {
	m := map[Severity]int{
		SeverityCritical: 0,
		SeverityHigh:     0,
		SeverityMedium:   0,
		SeverityLow:      0,
	}
	for _, f := range fs {
		m[f.Severity]++
	}
	return m
}
