package supply

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/aditya-c7/faultline/internal/finding"
)

// File is the subset of a scanned file supply checks need.
type File struct {
	Path    string
	Rel     string
	Content []byte
	Lines   []string
}

var (
	reCurl   = regexp.MustCompile(`(?i)\b(curl|wget)\b`)
	reNodeE  = regexp.MustCompile(`node\s+-e\b`)
	reB64    = regexp.MustCompile(`(?i)base64\s+(-d|--decode)|atob\s*\(`)
	rePipe   = regexp.MustCompile(`\|\s*(sh|bash|zsh)\b`)
	reAtob   = regexp.MustCompile(`eval\s*\(\s*atob\s*\(`)
	reFnB64  = regexp.MustCompile(`Function\s*\(\s*Buffer\.from\s*\([^)]*base64`)
	reEscape = regexp.MustCompile(`\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}`)
)

var popular = []string{
	"lodash", "react", "express", "axios", "chalk", "commander", "debug", "moment",
	"request", "async", "underscore", "vue", "webpack", "typescript", "jquery",
	"next", "eslint", "prettier", "dotenv", "uuid", "rxjs", "socket.io", "mongoose",
	"fastapi", "django", "flask", "requests", "numpy", "pandas", "pytest", "boto3",
	"urllib3", "setuptools", "pip", "cryptography", "pyyaml", "jinja2", "click",
}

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
			if base == "package-lock.json" || base == "npm-shrinkwrap.json" {
				fs = append(fs, checkLockInstall(f)...)
			}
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

// DriftFindings turns lockfile disagreements into findings.
func DriftFindings(name, detail string) finding.Finding {
	return finding.Finding{
		RuleID: "supply.lockfile-drift", Title: "lockfiles disagree on " + name,
		Description: "Multiple lockfiles resolve different versions of the same package.",
		Severity:    finding.SeverityHigh, Confidence: finding.ConfidenceHigh, Category: finding.CatSupply,
		CWE: "CWE-1104", File: "package.json", Line: 1, Snippet: detail,
		Evidence:    []string{detail},
		Remediation: "Regenerate lockfiles so every package manager resolves the same version.",
	}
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
		if reCurl.MatchString(script) || reNodeE.MatchString(script) || reB64.MatchString(script) || rePipe.MatchString(script) {
			sev = finding.SeverityHigh
			evidence = append(evidence, "install script has network, eval, decode, or shell-pipe capability")
			if reCurl.MatchString(script) && rePipe.MatchString(script) {
				sev = finding.SeverityCritical
			}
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
		for name, spec := range deps {
			if hit, dist, target := typosquat(name); hit {
				fs = append(fs, finding.Finding{
					RuleID: "supply.typosquat", Title: "possible typosquat of " + target,
					Description: name + " is within edit distance " + itoa(dist) + " of popular package " + target + ".",
					Severity:    finding.SeverityHigh, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply,
					CWE: "CWE-1357", File: f.Rel, Line: lineOf(f.Lines, name), Snippet: name + "@" + spec,
					Evidence:    []string{"Damerau-Levenshtein distance " + itoa(dist) + " from " + target},
					Remediation: "Confirm the package name is intentional.",
					Dev:         dev,
				})
			}
			if why := nonRegistry(spec); why != "" {
				fs = append(fs, finding.Finding{
					RuleID: "supply.non-registry", Title: "non-registry dependency " + name,
					Description: "The dependency is not resolved from the public registry.",
					Severity:    finding.SeverityHigh, Confidence: finding.ConfidenceHigh, Category: finding.CatSupply,
					CWE: "CWE-494", File: f.Rel, Line: lineOf(f.Lines, name), Snippet: name + ": " + spec,
					Evidence:    []string{why, "spec " + spec},
					Remediation: "Prefer registry versions pinned by a lockfile.",
					Dev:         dev,
				})
			}
		}
	}
	checkDeps(raw.Dependencies, false)
	checkDeps(raw.DevDependencies, true)
	return fs
}

func checkLockInstall(f File) []finding.Finding {
	var raw struct {
		Packages map[string]struct {
			HasInstallScript bool   `json:"hasInstallScript"`
			Version          string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	var fs []finding.Finding
	for path, meta := range raw.Packages {
		if !meta.HasInstallScript || path == "" {
			continue
		}
		name := path
		if i := strings.LastIndex(path, "node_modules/"); i >= 0 {
			name = path[i+len("node_modules/"):]
		}
		fs = append(fs, finding.Finding{
			RuleID: "supply.install-script", Title: "lockfile package has install script: " + name,
			Description: "The lockfile records hasInstallScript for this package.",
			Severity:    finding.SeverityMedium, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply,
			CWE: "CWE-506", File: f.Rel, Line: 1, Snippet: name + "@" + meta.Version,
			Evidence:    []string{"hasInstallScript true in " + filepath.Base(f.Rel)},
			Remediation: "Review the package install script before allowing it in CI.",
		})
	}
	return fs
}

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

func typosquat(name string) (bool, int, string) {
	base := strings.ToLower(name)
	base = strings.TrimPrefix(base, "@")
	if i := strings.Index(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	norm := strings.ReplaceAll(base, "_", "-")
	for _, pop := range popular {
		if norm == pop {
			return false, 0, ""
		}
		d := damerau(norm, pop)
		limit := 1
		if len(pop) >= 8 {
			limit = 2
		}
		if d > 0 && d <= limit {
			return true, d, pop
		}
	}
	return false, 0, ""
}

func nonRegistry(spec string) string {
	s := strings.TrimSpace(spec)
	switch {
	case strings.HasPrefix(s, "git+"), strings.HasPrefix(s, "git://"), strings.HasPrefix(s, "github:"):
		return "git dependency"
	case strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "https://"):
		return "remote tarball"
	case strings.HasPrefix(s, "file:"):
		return "file dependency"
	}
	return ""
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

func damerau(a, b string) int {
	ar, br := []rune(a), []rune(b)
	la, lb := len(ar), len(br)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			d[i][j] = min3(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ar[i-1] == br[j-2] && ar[i-2] == br[j-1] {
				if d[i-2][j-2]+1 < d[i][j] {
					d[i][j] = d[i-2][j-2] + 1
				}
			}
		}
	}
	return d[la][lb]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}
