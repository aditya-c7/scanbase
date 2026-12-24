package supply

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// File is the subset of a scanned file supply checks need.
type File struct {
	Path    string
	Rel     string
	Content []byte
	Lines   []string
}

var (
	reCurl   = regexp.MustCompile(`(?i)\b(curl|wget|invoke-webrequest)\b`)
	reNodeE  = regexp.MustCompile(`node\s+-e\b`)
	reB64    = regexp.MustCompile(`(?i)base64\s+(-d|--decode)|atob\s*\(`)
	rePipe   = regexp.MustCompile(`\|\s*(sh|bash|zsh)\b`)
	reAtob   = regexp.MustCompile(`eval\s*\(\s*atob\s*\(`)
	reFnB64  = regexp.MustCompile(`Function\s*\(\s*Buffer\.from\s*\([^)]*base64`)
	reEscape = regexp.MustCompile(`\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}`)
)

// Analyze runs offline supply-chain checks.
func Analyze(files []File) []finding.Finding {
	var fs []finding.Finding
	hasPkg, hasLock := false, false
	locks := map[string]bool{}
	for _, f := range files {
		base := filepath.Base(f.Rel)
		switch base {
		case "package.json":
			hasPkg = true
			fs = append(fs, checkPackageJSON(f)...)
		case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "npm-shrinkwrap.json":
			hasLock = true
			locks[base] = true
		case "requirements.txt":
			fs = append(fs, checkRequirements(f)...)
		case "go.mod":
			fs = append(fs, checkGoMod(f)...)
		}
		if isJS(f.Rel) {
			fs = append(fs, checkObfuscation(f)...)
		}
	}
	if hasPkg && !hasLock {
		fs = append(fs, finding.Finding{
			RuleID: "supply.missing-lockfile", Title: "npm manifest has no lockfile",
			Description: "Dependencies are not pinned by a lockfile, so installs are not reproducible.",
			Severity:    finding.SeverityMedium, Confidence: finding.ConfidenceHigh, Category: finding.CatSupply,
			CWE: "CWE-1104", File: "package.json", Line: 1,
			Evidence:    []string{"package.json present", "no package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock, or npm-shrinkwrap.json"},
			Remediation: "Commit a lockfile and install from it in CI.",
		})
	}
	if locks["npm-shrinkwrap.json"] && locks["package-lock.json"] {
		fs = append(fs, finding.Finding{
			RuleID: "supply.shrinkwrap", Title: "npm-shrinkwrap.json alongside package-lock.json",
			Description: "Two npm lockfiles can disagree about the installed tree.",
			Severity:    finding.SeverityMedium, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply,
			CWE: "CWE-1104", File: "npm-shrinkwrap.json", Line: 1,
			Evidence:    []string{"both npm-shrinkwrap.json and package-lock.json are present"},
			Remediation: "Keep a single npm lockfile.",
		})
	}
	return fs
}

var (
	reShellExec = regexp.MustCompile(`(?i)\beval\b|child_process|powershell\b.*-enc|/dev/tcp/|\bnc\s+-`)
	reNetwork   = regexp.MustCompile(`(?i)https?://|\bfetch\s*\(|require\(['"](?:https?|net|dns)['"]\)`)
	reEnv       = regexp.MustCompile(`process\.env|\$\{?[A-Z_]*(TOKEN|SECRET|KEY|PASSWORD)`)
	reCommitPin = regexp.MustCompile(`(?:#|/tar\.gz/|/archive/)[0-9a-fA-F]{40}(?:\.tar\.gz)?$`)
	reShorthand = regexp.MustCompile(`^[A-Za-z0-9][\w.-]*/[\w.-]+(#.*)?$`)
)

// judgeScript returns why an install script is dangerous, or "".
func judgeScript(script string) (finding.Severity, string) {
	switch {
	case script == "":
		return "", ""
	case reCurl.MatchString(script) && rePipe.MatchString(script):
		return finding.SeverityCritical, "downloads and pipes into a shell"
	case reEnv.MatchString(script) && (reNetwork.MatchString(script) || reCurl.MatchString(script)):
		return finding.SeverityCritical, "reads environment secrets and talks to the network"
	case reCurl.MatchString(script), reNodeE.MatchString(script), reB64.MatchString(script), rePipe.MatchString(script), reShellExec.MatchString(script):
		return finding.SeverityHigh, "install script has network, eval, decode, or shell-pipe capability"
	}
	return "", ""
}

func checkPackageJSON(f File) []finding.Finding {
	var raw struct {
		Scripts         map[string]string `json:"scripts"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	var fs []finding.Finding
	for _, hook := range []string{"preinstall", "install", "postinstall", "prepare"} {
		script, ok := raw.Scripts[hook]
		if !ok || strings.TrimSpace(script) == "" {
			continue
		}
		sev := finding.SeverityMedium
		evidence := []string{"package.json scripts." + hook + " = " + script}
		if bad, why := judgeScript(script); why != "" {
			sev = bad
			evidence = append(evidence, why)
		}
		fs = append(fs, finding.Finding{
			RuleID: "supply.install-script", Title: "lifecycle script " + hook,
			Description: "Install scripts run automatically and are a common supply-chain execution path.",
			Severity:    sev, Confidence: finding.ConfidenceHigh, Category: finding.CatSupply,
			CWE: "CWE-506", File: f.Rel, Line: lineOf(f.Lines, hook), Snippet: script,
			Evidence: evidence, Remediation: "Remove install scripts or pin and review every command they run.",
		})
	}
	checkDeps := func(deps map[string]string, dev bool) {
		names := make([]string, 0, len(deps))
		for name := range deps {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			spec := deps[name]
			if hit, dist, target := typosquat(name, "npm"); hit {
				f := typosquatFinding(name, target, dist, f.Rel, lineOf(f.Lines, name), name+"@"+spec)
				f.Dev = dev
				fs = append(fs, f)
			}
			if why, sev := nonRegistry(spec); why != "" {
				g := finding.Finding{
					RuleID: "supply.non-registry", Title: "non-registry dependency " + name,
					Description: "The dependency is not resolved from the public registry.",
					Severity:    sev, Confidence: finding.ConfidenceHigh, Category: finding.CatSupply,
					CWE: "CWE-494", File: f.Rel, Line: lineOf(f.Lines, name), Snippet: name + ": " + spec,
					Evidence:    []string{why, "spec " + spec},
					Remediation: "Prefer registry versions, or pin git sources to a full commit SHA.",
					Dev:         dev,
				}
				if sev == finding.SeverityLow {
					g.Tier = finding.TierReview
				}
				fs = append(fs, g)
			}
		}
	}
	checkDeps(raw.Dependencies, false)
	checkDeps(raw.DevDependencies, true)
	return fs
}

func typosquatFinding(name, target string, dist int, file string, line int, snippet string) finding.Finding {
	return finding.Finding{
		RuleID: "supply.typosquat", Title: "possible typosquat of " + target,
		Description: name + " imitates the popular package " + target + ".",
		Severity:    finding.SeverityHigh, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply,
		CWE: "CWE-1357", File: file, Line: line, Snippet: snippet,
		Evidence:    []string{"Damerau-Levenshtein distance " + itoa(dist) + " from " + target},
		Remediation: "Confirm the package name is intentional.",
	}
}

func checkRequirements(f File) []finding.Finding {
	var fs []finding.Finding
	for i, line := range f.Lines {
		name := reReqName.FindString(strings.TrimSpace(line))
		if name == "" {
			continue
		}
		if hit, dist, target := typosquat(name, "PyPI"); hit {
			fs = append(fs, typosquatFinding(name, target, dist, f.Rel, i+1, strings.TrimSpace(line)))
		}
	}
	return fs
}

var reReqName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*`)

func checkGoMod(f File) []finding.Finding {
	var fs []finding.Finding
	for i, line := range f.Lines {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, "replace ") && trim != "replace (" && !strings.Contains(trim, " => ") {
			continue
		}
		if strings.HasPrefix(trim, "replace") || strings.Contains(trim, "=>") {
			if strings.Contains(trim, "../") || strings.Contains(trim, "http://") || strings.Contains(trim, "https://") || strings.Contains(trim, ".git") {
				fs = append(fs, finding.Finding{
					RuleID: "supply.go-replace", Title: "suspicious Go replace directive",
					Description: "A replace directive points at a local, git, or remote module.",
					Severity:    finding.SeverityMedium, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply,
					CWE: "CWE-494", File: f.Rel, Line: i + 1, Snippet: trim,
					Evidence:    []string{"replace directive: " + trim},
					Remediation: "Confirm the replacement module is trusted and pinned.",
				})
			}
		}
	}
	return fs
}

func checkObfuscation(f File) []finding.Finding {
	rel := filepath.ToSlash(f.Rel)
	if strings.Contains(rel, "/dist/") || strings.Contains(rel, "/build/") || strings.HasPrefix(rel, "dist/") || strings.HasPrefix(rel, "build/") {
		return nil
	}
	var fs []finding.Finding
	for i, line := range f.Lines {
		if reAtob.MatchString(line) || reFnB64.MatchString(line) {
			fs = append(fs, finding.Finding{
				RuleID: "supply.obfuscated", Title: "decoded payload passed to eval/Function",
				Description: "Base64-decoded code execution is a common obfuscated payload pattern.",
				Severity:    finding.SeverityCritical, Confidence: finding.ConfidenceHigh, Category: finding.CatSupply,
				CWE: "CWE-506", File: f.Rel, Line: i + 1, Snippet: strings.TrimSpace(line),
				Evidence:    []string{"eval/Function invoked on a base64 decode"},
				Remediation: "Remove dynamic decoding of executable code.",
			})
		}
		esc := len(reEscape.FindAllString(line, -1))
		if esc >= 12 && utf8.RuneCountInString(line) > 40 {
			fs = append(fs, finding.Finding{
				RuleID: "supply.obfuscated", Title: "high escape-sequence density",
				Description: "A source line is dominated by hex or unicode escapes.",
				Severity:    finding.SeverityMedium, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply,
				CWE: "CWE-506", File: f.Rel, Line: i + 1, Snippet: trimSnippet(line),
				Evidence:    []string{itoa(esc) + " escape sequences on one line"},
				Remediation: "Replace escaped payloads with readable source.",
			})
		}
		if len(line) > 2000 {
			fs = append(fs, finding.Finding{
				RuleID: "supply.obfuscated", Title: "extreme single-line length",
				Description: "Very long lines outside build output often hide minified or obfuscated payloads.",
				Severity:    finding.SeverityLow, Confidence: finding.ConfidenceLow, Category: finding.CatSupply,
				CWE: "CWE-506", File: f.Rel, Line: i + 1, Snippet: trimSnippet(line),
				Evidence:    []string{"line length " + itoa(len(line))},
				Tier:        finding.TierReview,
				Remediation: "Confirm the line is generated or split it.",
			})
		}
	}
	return fs
}

// nonRegistry classifies a manifest spec that bypasses the registry. Local
// paths that stay inside the repository are fine.
func nonRegistry(spec string) (string, finding.Severity) {
	s := strings.TrimSpace(spec)
	git := strings.HasPrefix(s, "git+") || strings.HasPrefix(s, "git://") || strings.HasPrefix(s, "github:") ||
		strings.HasPrefix(s, "gitlab:") || strings.HasPrefix(s, "bitbucket:") || reShorthand.MatchString(s)
	switch {
	case git && reCommitPin.MatchString(s):
		return "git dependency pinned to a commit", finding.SeverityLow
	case git:
		return "git dependency on a floating ref", finding.SeverityMedium
	case strings.HasPrefix(s, "http://"):
		return "remote tarball over plain http", finding.SeverityHigh
	case strings.HasPrefix(s, "https://"):
		return "remote tarball", finding.SeverityHigh
	case strings.HasPrefix(s, "file:") || strings.HasPrefix(s, "link:"):
		target := s[strings.Index(s, ":")+1:]
		if strings.HasPrefix(target, "/") || strings.HasPrefix(target, "..") {
			return "file dependency outside the project", finding.SeverityMedium
		}
	}
	return "", ""
}

func isJS(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
		return true
	}
	return false
}

func lineOf(lines []string, needle string) int {
	for i, line := range lines {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 1
}

func trimSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		return s[:160]
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
