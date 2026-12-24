package polyglot

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/lex"
)

// Analyze dispatches to language-specific scanners.
func Analyze(path string, src []byte) []finding.Finding {
	base := filepath.Base(path)
	ext := strings.ToLower(filepath.Ext(path))
	lines := finding.Lines(src)
	switch {
	case ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" || ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".cts":
		return filter(analyzeJS(path, ext, src, lines), lines)
	case ext == ".py":
		return filter(analyzePython(path, src, lines), lines)
	case base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") || strings.HasSuffix(strings.ToLower(base), ".dockerfile"):
		return filter(scanDocker(path, lines), lines)
	case ext == ".yml" || ext == ".yaml":
		return filter(scanYAML(path, lines), lines)
	}
	return nil
}

func filter(fs []finding.Finding, lines []string) []finding.Finding {
	for i := range fs {
		if ig, ok := finding.IgnoreFor(lines, fs[i].Line, fs[i].RuleID); ok {
			fs[i].Tier = finding.TierSuppressed
			fs[i].SuppressedReason = ig.Reason
			fs[i].Evidence = append(fs[i].Evidence, "suppressed: "+ig.Reason)
		}
	}
	return fs
}

func stripJSLine(line string) string {
	inStr := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inStr != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			inStr = c
			continue
		}
		if c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[:i]
		}
	}
	return line
}

func stripPyLine(line string) string {
	inStr := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inStr != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inStr = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func add(fs *[]finding.Finding, path string, line int, snippet string, f finding.Finding) {
	f.File = path
	f.Line = line
	f.Snippet = strings.TrimSpace(snippet)
	if f.Confidence == "" {
		f.Confidence = finding.ConfidenceHigh
	}
	*fs = append(*fs, f)
}

var (
	reEval         = regexp.MustCompile(`\beval\s*\(`)
	reNewFunction  = regexp.MustCompile(`\bnew\s+Function\s*\(`)
	reDSIH         = regexp.MustCompile(`dangerouslySetInnerHTML`)
	reExecInterp   = regexp.MustCompile("(?:exec|execSync|spawn|spawnSync)\\s*\\(\\s*`[^`]*\\$\\{")
	reExecConcat   = regexp.MustCompile(`(?:exec|execSync)\s*\(\s*[^)]*\+`)
	reSQLInterp    = regexp.MustCompile("(?:query|execute|raw)\\s*\\(\\s*`[^`]*\\$\\{")
	reSQLConcat    = regexp.MustCompile(`(?:query|execute)\s*\(\s*['"][^'"]*['"]\s*\+`)
	reRejectUnauth = regexp.MustCompile(`rejectUnauthorized\s*:\s*false`)
	reCORSStar     = regexp.MustCompile(`origin\s*:\s*['"]\*['"]`)
	reCORSCreds    = regexp.MustCompile(`credentials\s*:\s*true`)
)

var (
	reEvalCall  = regexp.MustCompile(`\beval\s*\(\s*([^)]*)\)`)
	reFuncCall  = regexp.MustCompile(`\bnew\s+Function\s*\(\s*([^)]*)\)`)
	reCPCall    = regexp.MustCompile(`\b(?:([A-Za-z_$][\w$]*)\.)?(exec|execSync|spawn|spawnSync|fork)\s*\(`)
	reConstBind = regexp.MustCompile(`(?m)\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*(['"])([^'"]*)['"]`)
)

func scanJS(path string, src []byte, lines []string) []finding.Finding {
	var fs []finding.Finding
	mask := lex.CodeMask(lex.LangJS, src)
	codeLines := finding.Lines(mask)
	codeJoined := string(mask)
	rawJoined := strings.Join(lines, "\n")
	binds := ParseJSBindings(rawJoined)
	consts := map[string]string{}
	for _, m := range reConstBind.FindAllStringSubmatch(rawJoined, -1) {
		consts[m[1]] = m[3]
	}
	corsStar := reCORSStar.MatchString(codeJoined) || reCORSStar.MatchString(rawJoined)
	corsCreds := reCORSCreds.MatchString(codeJoined) || reCORSCreds.MatchString(rawJoined)

	for i := range lines {
		raw := lines[i]
		code := ""
		if i < len(codeLines) {
			code = codeLines[i]
		}
		n := i + 1
		if reEval.MatchString(code) {
			f := finding.Finding{RuleID: "js.eval", Title: "eval() executes dynamic code", Description: "eval on attacker-controlled strings is remote code execution.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Parse data with JSON.parse or a dedicated parser. Never eval user input.", Evidence: []string{"eval call appears in executable code"}}
			if constantCallArg(raw, reEvalCall, consts) {
				f.Severity = finding.SeverityLow
				f.Confidence = finding.ConfidenceLow
				f.Tier = finding.TierReview
				f.Evidence = append(f.Evidence, "constant string literal argument")
			}
			add(&fs, path, n, raw, f)
		}
		if reNewFunction.MatchString(code) {
			f := finding.Finding{RuleID: "js.new-function", Title: "new Function() compiles dynamic code", Description: "new Function is equivalent to eval.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Avoid dynamic function construction.", Evidence: []string{"Function constructor appears in executable code"}}
			if constantCallArg(raw, reFuncCall, consts) {
				f.Severity = finding.SeverityLow
				f.Confidence = finding.ConfidenceLow
				f.Tier = finding.TierReview
				f.Evidence = append(f.Evidence, "constant string literal argument")
			}
			add(&fs, path, n, raw, f)
		}
		if reDSIH.MatchString(code) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "js.dangerous-html", Title: "dangerouslySetInnerHTML used", Description: "Unsanitized HTML injection leads to XSS.", Severity: finding.SeverityHigh, Category: finding.CatXSS, CWE: "CWE-79", Remediation: "Sanitize with DOMPurify or render text nodes instead of HTML.", Evidence: []string{"dangerouslySetInnerHTML in executable code"}})
		}
		if m := reCPCall.FindStringSubmatch(code); m != nil && binds.ResolvesChildProcess(m[1], m[2]) {
			// Look at the raw line for interpolation; template expressions stay visible in the mask.
			probe := raw + "\n" + code
			if reExecInterp.MatchString(probe) || reExecConcat.MatchString(probe) || strings.Contains(raw, "${") || strings.Contains(code, "+") {
				add(&fs, path, n, raw, finding.Finding{RuleID: "js.child-process", Title: "child_process command built from interpolation", Description: "Shell command strings with interpolated values allow command injection.", Severity: finding.SeverityCritical, Category: finding.CatCMDi, CWE: "CWE-78", Remediation: "Use execFile/spawn with an argv array and no shell.", Evidence: []string{"call resolves to child_process." + m[2], "command argument is interpolated or concatenated"}})
			}
		}
		if reSQLInterp.MatchString(raw) || reSQLConcat.MatchString(code) || reSQLInterp.MatchString(code) {
			if strings.Contains(code, "query") || strings.Contains(code, "execute") || strings.Contains(raw, "query") {
				add(&fs, path, n, raw, finding.Finding{RuleID: "js.sql-interp", Title: "SQL built with string interpolation", Description: "Interpolating values into SQL enables injection.", Severity: finding.SeverityCritical, Category: finding.CatSQLi, CWE: "CWE-89", Remediation: "Use parameterized queries ($1, ?).", Evidence: []string{"SQL call interpolates a value"}})
			}
		}
		if reRejectUnauth.MatchString(code) || reRejectUnauth.MatchString(raw) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "js.tls-reject", Title: "TLS rejectUnauthorized disabled", Description: "Certificate verification is turned off.", Severity: finding.SeverityHigh, Category: finding.CatCrypto, CWE: "CWE-295", Remediation: "Leave rejectUnauthorized true and configure a CA bundle if needed.", Evidence: []string{"rejectUnauthorized: false"}})
		}
		if corsStar && corsCreds && reCORSStar.MatchString(raw) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "js.cors-credentials", Title: "wildcard CORS with credentials", Description: "Access-Control-Allow-Origin: * combined with credentials: true is unsafe and browsers reject it; reflecting any origin with credentials is worse.", Severity: finding.SeverityHigh, Category: finding.CatPolyglot, CWE: "CWE-942", Remediation: "Allow-list explicit origins when credentials are enabled.", Evidence: []string{"origin * with credentials true in the same file"}})
		}
	}
	return fs
}

func constantCallArg(code string, re *regexp.Regexp, consts map[string]string) bool {
	m := re.FindStringSubmatch(code)
	if len(m) < 2 {
		return false
	}
	arg := strings.TrimSpace(m[1])
	if arg == "" {
		return false
	}
	// Only the first argument matters.
	if i := strings.Index(arg, ","); i >= 0 {
		arg = strings.TrimSpace(arg[:i])
	}
	if len(arg) >= 2 {
		q := arg[0]
		if (q == '\'' || q == '"' || q == '`') && arg[len(arg)-1] == q && !strings.Contains(arg, "${") {
			return true
		}
	}
	if _, ok := consts[arg]; ok {
		return true
	}
	return false
}

var (
	rePyEval      = regexp.MustCompile(`\beval\s*\(`)
	rePyExec      = regexp.MustCompile(`\bexec\s*\(`)
	rePickle      = regexp.MustCompile(`\bpickle\.loads?\s*\(`)
	reYamlLoad    = regexp.MustCompile(`\byaml\.load\s*\(`)
	reSafeLoader  = regexp.MustCompile(`SafeLoader|safe_load`)
	reShellTrue   = regexp.MustCompile(`shell\s*=\s*True`)
	reVerifyFalse = regexp.MustCompile(`verify\s*=\s*False`)
	rePySQLF      = regexp.MustCompile(`\.execute\s*\(\s*f['"]`)
	rePySQLPct    = regexp.MustCompile(`\.execute\s*\(\s*['"].*%[sd]`)
	rePySQLFmt    = regexp.MustCompile(`\.execute\s*\(\s*['"].*['"]\s*%`)
	rePySQLPlus   = regexp.MustCompile(`\.execute\s*\(\s*['"].*['"]\s*\+`)
)

func scanPython(path string, src []byte, lines []string) []finding.Finding {
	var fs []finding.Finding
	mask := lex.CodeMask(lex.LangPython, src)
	codeLines := finding.Lines(mask)
	for i, raw := range lines {
		line := ""
		if i < len(codeLines) {
			line = codeLines[i]
		}
		n := i + 1
		if rePyEval.MatchString(line) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "py.eval", Title: "eval() executes dynamic code", Description: "eval on untrusted strings is code execution.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Use ast.literal_eval for literals, or a real parser."})
		}
		if rePyExec.MatchString(line) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "py.exec", Title: "exec() executes dynamic code", Description: "exec on untrusted strings is code execution.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Do not exec user-controlled strings."})
		}
		if rePickle.MatchString(line) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "py.pickle", Title: "pickle deserialization", Description: "pickle.loads on untrusted data can execute arbitrary code.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-502", Remediation: "Use JSON or another safe format for untrusted data."})
		}
		if reYamlLoad.MatchString(line) && !reSafeLoader.MatchString(line) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "py.yaml-load", Title: "yaml.load without SafeLoader", Description: "PyYAML load can construct arbitrary Python objects.", Severity: finding.SeverityHigh, Category: finding.CatPolyglot, CWE: "CWE-502", Remediation: "Use yaml.safe_load or Loader=yaml.SafeLoader."})
		}
		if reShellTrue.MatchString(line) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "py.shell-true", Title: "subprocess with shell=True", Description: "shell=True interpolates metacharacters and enables command injection.", Severity: finding.SeverityHigh, Category: finding.CatCMDi, CWE: "CWE-78", Remediation: "Pass argv as a list and leave shell=False."})
		}
		if reVerifyFalse.MatchString(line) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "py.tls-verify", Title: "TLS verification disabled", Description: "verify=False allows MITM.", Severity: finding.SeverityHigh, Category: finding.CatCrypto, CWE: "CWE-295", Remediation: "Leave certificate verification enabled."})
		}
		// SQL text lives inside string literals, so match the raw line only when the call itself is code.
		if (strings.Contains(line, "execute") || strings.Contains(line, "executemany")) &&
			(rePySQLF.MatchString(raw) || rePySQLPct.MatchString(raw) || rePySQLFmt.MatchString(raw) || rePySQLPlus.MatchString(raw)) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "py.sql-format", Title: "SQL built with string formatting", Description: "Formatting values into SQL enables injection.", Severity: finding.SeverityCritical, Category: finding.CatSQLi, CWE: "CWE-89", Remediation: "Use bound parameters: cursor.execute(sql, (value,)).", Evidence: []string{"execute call formats SQL on this line"}})
		}
	}
	return fs
}

func scanDocker(path string, lines []string) []finding.Finding {
	var fs []finding.Finding
	hasUser := false
	userRoot := false
	userLine := 0
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "USER ") {
			hasUser = true
			userLine = n
			u := strings.TrimSpace(line[5:])
			if u == "root" || u == "0" {
				userRoot = true
			}
		}
		if strings.Contains(line, "curl") && (strings.Contains(line, "| sh") || strings.Contains(line, "| bash") || strings.Contains(line, "|sh") || strings.Contains(line, "|bash")) {
			add(&fs, path, n, raw, finding.Finding{RuleID: "docker.curl-pipe", Title: "curl piped to a shell", Description: "Downloading and executing remote scripts skips integrity checks.", Severity: finding.SeverityHigh, Category: finding.CatDocker, CWE: "CWE-494", Remediation: "Download, verify checksums/signatures, then execute."})
		}
		if strings.HasPrefix(upper, "ENV ") || strings.HasPrefix(upper, "ARG ") {
			low := strings.ToLower(line)
			if strings.Contains(low, "password") || strings.Contains(low, "secret") || strings.Contains(low, "api_key") || strings.Contains(low, "token") {
				add(&fs, path, n, raw, finding.Finding{RuleID: "docker.secret-env", Title: "secret-like value in ENV/ARG", Description: "Secrets in Dockerfile ENV/ARG persist in image history.", Severity: finding.SeverityHigh, Category: finding.CatSecret, CWE: "CWE-798", Remediation: "Inject secrets at runtime or use BuildKit secret mounts."})
			}
		}
		if strings.Contains(line, "chmod 777") || strings.Contains(line, "chmod 0777") {
			add(&fs, path, n, raw, finding.Finding{RuleID: "docker.chmod-777", Title: "chmod 777 in image", Description: "World-writable files in images are a privilege and tampering risk.", Severity: finding.SeverityMedium, Category: finding.CatDocker, CWE: "CWE-732", Remediation: "Use least-privilege modes such as 755/644."})
		}
	}
	if !hasUser {
		add(&fs, path, 1, linesFirst(lines), finding.Finding{RuleID: "docker.missing-user", Title: "Dockerfile has no USER instruction", Description: "The container will run as root by default.", Severity: finding.SeverityMedium, Category: finding.CatDocker, CWE: "CWE-250", Remediation: "Create a non-root user and add USER before CMD/ENTRYPOINT."})
	} else if userRoot {
		add(&fs, path, userLine, "USER root", finding.Finding{RuleID: "docker.user-root", Title: "Dockerfile runs as root", Description: "USER root keeps the process fully privileged inside the container.", Severity: finding.SeverityMedium, Category: finding.CatDocker, CWE: "CWE-250", Remediation: "Switch to a dedicated non-root user."})
	}
	return fs
}

func linesFirst(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return lines[0]
}

func scanYAML(path string, lines []string) []finding.Finding {
	var fs []finding.Finding
	joined := strings.ToLower(strings.Join(lines, "\n"))
	looksK8s := strings.Contains(joined, "apiversion:") && strings.Contains(joined, "kind:")
	if !looksK8s {
		return nil
	}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1
		compact := strings.ReplaceAll(strings.ToLower(line), " ", "")
		if strings.Contains(compact, "privileged:true") {
			add(&fs, path, n, raw, finding.Finding{RuleID: "k8s.privileged", Title: "privileged container", Description: "privileged: true disables isolation and is equivalent to host root.", Severity: finding.SeverityCritical, Category: finding.CatK8s, CWE: "CWE-250", Remediation: "Drop privileged mode and add only required capabilities."})
		}
		if strings.Contains(compact, "allowprivilegeescalation:true") {
			add(&fs, path, n, raw, finding.Finding{RuleID: "k8s.priv-esc", Title: "allowPrivilegeEscalation enabled", Description: "The process can gain more privileges than its parent.", Severity: finding.SeverityHigh, Category: finding.CatK8s, CWE: "CWE-250", Remediation: "Set allowPrivilegeEscalation: false."})
		}
	}
	return fs
}
