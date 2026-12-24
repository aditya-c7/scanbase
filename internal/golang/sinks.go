package golang

import (
	"go/ast"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

func (a *analyzer) checkExprSinks(e ast.Expr, env *taintEnv, fn *ast.FuncDecl) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if lit, ok := n.(*ast.FuncLit); ok {
			a.walkClosure(lit, nil, env, fn)
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		a.checkCallSink(call, env, fn)
		return true
	})
}

func (a *analyzer) checkCallSink(call *ast.CallExpr, env *taintEnv, fn *ast.FuncDecl) {
	recv, name := callParts(call)

	// SQL sinks
	switch name {
	case "Query", "QueryRow", "Exec", "QueryContext", "QueryRowContext", "ExecContext":
		if name == "Query" && len(call.Args) == 0 {
			break // r.URL.Query()
		}
		qidx := 0
		if strings.HasSuffix(name, "Context") {
			qidx = 1
		}
		if qidx < len(call.Args) {
			a.maybeSQL(call, call.Args[qidx], env, name)
		}
	}

	// Command injection
	if (recv == "exec" && (name == "Command" || name == "CommandContext")) || name == "Command" && recv == "exec" {
		a.maybeCmd(call, env)
	}

	// GORM / ORM SQL injection
	if name == "Raw" || name == "Where" || name == "Having" || name == "Order" {
		if len(call.Args) > 0 {
			a.maybeSQL(call, call.Args[0], env, name)
		}
	}

	// Open redirect
	if recv == "http" && name == "Redirect" && len(call.Args) >= 3 {
		tv := a.eval(call.Args[2], env)
		if tv.tainted && !tv.neutralized() && !a.sameOrigin(call.Args[2], env) {
			conf := finding.ConfidenceHigh
			if tv.contained {
				conf = finding.ConfidenceMedium // a prefix check exists
			}
			a.taintFinding(call, tv, finding.Finding{
				Confidence:  conf,
				RuleID:      "go.open-redirect",
				Title:       "Open redirect via tainted URL",
				Description: "http.Redirect is called with a destination derived from untrusted input, allowing phishing redirects.",
				Severity:    finding.SeverityHigh,
				Category:    finding.CatRedirect,
				CWE:         "CWE-601",
				OWASP:       "A01:2025-Broken Access Control",
				Remediation: "Allow-list redirect targets or require a relative path that stays on this host.",
				FixSnippet:  "if !strings.HasPrefix(next, \"/\") || strings.HasPrefix(next, \"//\") { next = \"/\" }\nhttp.Redirect(w, r, next, http.StatusFound)",
			})
		}
	}

	// Custom sinks from config
	if a.extraSink(recv, name) {
		for _, arg := range call.Args {
			tv := a.eval(arg, env)
			if tv.tainted && !tv.neutralized() {
				a.taintFinding(call, tv, finding.Finding{
					RuleID:      "go.custom-sink",
					Title:       "Tainted data reached custom sink " + recv + "." + name,
					Description: "A project-defined sink received untrusted input.",
					Severity:    finding.SeverityHigh,
					Category:    finding.CatPolyglot,
					CWE:         "CWE-20",
					Remediation: "Validate or sanitize the value before calling this sink.",
				})
				break
			}
		}
	}

	// Inter-procedural helper sinks
	a.checkHelperSink(call, env)

	// Path traversal
	pathSinks := map[string]int{
		"Open": 0, "ReadFile": 0, "WriteFile": 0, "OpenFile": 0, "Create": 0,
		"ServeFile": 1, // http.ServeFile(w, r, path)
	}
	if idx, ok := pathSinks[name]; ok {
		pkgOK := recv == "os" || recv == "ioutil" || recv == "http" || recv == ""
		if name == "ServeFile" {
			pkgOK = recv == "http"
			idx = 2
		}
		if name == "Open" && recv != "os" {
			pkgOK = false
		}
		if pkgOK && idx < len(call.Args) {
			a.maybePath(call, call.Args[idx], env, recv+"."+name)
		}
	}

	// SSRF
	if (name == "Get" || name == "Head" || name == "Post" || name == "PostForm") && len(call.Args) > 0 && a.isHTTPClient(recv) {
		a.maybeSSRF(call, call.Args[0], env, "http.Client."+name)
	}
	switch {
	case recv == "http" && (name == "Get" || name == "Head" || name == "Post" || name == "PostForm"):
		if len(call.Args) > 0 {
			a.maybeSSRF(call, call.Args[0], env, "http."+name)
		}
	case recv == "http" && name == "NewRequest":
		if len(call.Args) > 1 {
			a.maybeSSRF(call, call.Args[1], env, "http.NewRequest")
		}
	case recv == "http" && name == "NewRequestWithContext":
		if len(call.Args) > 2 {
			a.maybeSSRF(call, call.Args[2], env, "http.NewRequestWithContext")
		}
	}

	// XSS: template.HTML / JS / URL / HTMLAttr
	if recv == "template" && (name == "HTML" || name == "JS" || name == "HTMLAttr" || name == "URL" || name == "CSS") {
		if len(call.Args) > 0 {
			tv := a.eval(call.Args[0], env)
			if tv.tainted && !tv.htmlEscaped && !tv.neutralized() {
				a.taintFinding(call, tv, finding.Finding{
					RuleID:      "go.xss.template",
					Title:       "Untrusted data converted to template." + name,
					Description: "Tainted input is cast to an unescaped template type, which can produce XSS.",
					Severity:    finding.SeverityHigh,
					Category:    finding.CatXSS,
					CWE:         "CWE-79",
					OWASP:       "A05:2025-Injection",
					Remediation: "Keep untrusted data as plain strings and let html/template escape it. Never convert request input to template.HTML/JS.",
					FixSnippet:  "// pass the raw string into the template; html/template escapes by default\n_ = tmpl.Execute(w, data)",
				})
			}
		}
	}

	// Direct write of tainted data to ResponseWriter
	if name == "Write" || name == "WriteString" {
		if a.isResponseWriter(recv, fn) && len(call.Args) > 0 {
			tv := a.eval(call.Args[0], env)
			if tv.tainted && !tv.htmlEscaped && !tv.neutralized() {
				a.taintFinding(call, tv, finding.Finding{
					RuleID:      "go.xss.writer",
					Title:       "Untrusted data written to HTTP response",
					Description: "Tainted input is written directly to an http.ResponseWriter without encoding.",
					Severity:    finding.SeverityHigh,
					Category:    finding.CatXSS,
					CWE:         "CWE-79",
					OWASP:       "A05:2025-Injection",
					Remediation: "HTML-escape untrusted output or render it through html/template.",
					FixSnippet:  "io.WriteString(w, html.EscapeString(user))",
				})
			}
		}
	}
	if recv == "fmt" && (name == "Fprintf" || name == "Fprint" || name == "Fprintln") && len(call.Args) > 0 {
		if a.isResponseWriter(identName(call.Args[0]), fn) || a.isResponseWriter(exprString(call.Args[0]), fn) {
			for _, arg := range call.Args[1:] {
				tv := a.eval(arg, env)
				if tv.tainted && !tv.htmlEscaped && !tv.neutralized() {
					a.taintFinding(call, tv, finding.Finding{
						RuleID:      "go.xss.fprintf",
						Title:       "Untrusted data formatted into HTTP response",
						Description: "Tainted input is written to the response via fmt." + name + ".",
						Severity:    finding.SeverityHigh,
						Category:    finding.CatXSS,
						CWE:         "CWE-79",
						OWASP:       "A05:2025-Injection",
						Remediation: "Escape untrusted values with html.EscapeString before writing, or use html/template.",
						FixSnippet:  "fmt.Fprint(w, html.EscapeString(user))",
					})
					break
				}
			}
		}
	}
}

func (a *analyzer) isResponseWriter(name string, fn *ast.FuncDecl) bool {
	n := strings.ToLower(name)
	if n == "w" || n == "rw" || n == "writer" || n == "resp" || n == "response" {
		return true
	}
	if fn == nil || fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	for _, p := range fn.Type.Params.List {
		typ := exprString(p.Type)
		if strings.Contains(typ, "ResponseWriter") {
			for _, id := range p.Names {
				if id.Name == name {
					return true
				}
			}
		}
	}
	return false
}

func (a *analyzer) maybeSQL(call *ast.CallExpr, query ast.Expr, env *taintEnv, method string) {
	tv := a.eval(query, env)
	if !tv.tainted || tv.neutralized() {
		return
	}
	// Constant SQL with tainted bind args is safe — we only look at the query expression.
	if lit, ok := isStringLit(query); ok && !strings.Contains(lit, "%") {
		return
	}
	a.taintFinding(call, tv, finding.Finding{
		RuleID:      "go.sqli",
		Title:       "SQL injection via tainted query string",
		Description: "A SQL statement built from untrusted input is passed to " + method + ". Use bound parameters instead of concatenating input into SQL.",
		Severity:    finding.SeverityCritical,
		Category:    finding.CatSQLi,
		CWE:         "CWE-89",
		OWASP:       "A05:2025-Injection",
		Remediation: "Keep the SQL text constant and pass user input only as query arguments (placeholders).",
		FixSnippet:  "db.Query(\"SELECT * FROM users WHERE id = $1\", id)",
	})
}

func (a *analyzer) maybeCmd(call *ast.CallExpr, env *taintEnv) {
	if len(call.Args) == 0 {
		return
	}
	start := 0
	_, name := callParts(call)
	if name == "CommandContext" {
		start = 1
	}
	if start >= len(call.Args) {
		return
	}
	cmdArg := call.Args[start]
	cmdTV := a.eval(cmdArg, env)
	cmdLit, cmdIsLit := isStringLit(cmdArg)
	if cmdTV.tainted && !cmdTV.neutralized() {
		a.taintFinding(call, cmdTV, finding.Finding{
			RuleID:      "go.cmdi",
			Title:       "Command injection via tainted executable",
			Description: "The program name passed to exec.Command is controlled by untrusted input.",
			Severity:    finding.SeverityCritical,
			Category:    finding.CatCMDi,
			CWE:         "CWE-78",
			OWASP:       "A05:2025-Injection",
			Remediation: "Use a fixed executable and pass untrusted data only as separate argv entries — never through a shell.",
			FixSnippet:  "exec.Command(\"/usr/bin/convert\", userFile)",
		})
		return
	}
	shell := cmdIsLit && isShell(cmdLit)
	if !shell {
		return
	}
	for _, arg := range call.Args[start+1:] {
		tv := a.eval(arg, env)
		if tv.tainted && !tv.neutralized() {
			a.taintFinding(call, tv, finding.Finding{
				RuleID:      "go.cmdi",
				Title:       "Command injection via shell -c / tainted shell argument",
				Description: "Untrusted input is passed to a shell interpreter. Metacharacters can execute arbitrary commands.",
				Severity:    finding.SeverityCritical,
				Category:    finding.CatCMDi,
				CWE:         "CWE-78",
				OWASP:       "A05:2025-Injection",
				Remediation: "Avoid shells. Invoke the target binary directly with argv, and validate inputs.",
				FixSnippet:  "exec.Command(\"grep\", \"-F\", userPattern, path)",
			})
			return
		}
	}
}

func (a *analyzer) maybePath(call *ast.CallExpr, pathArg ast.Expr, env *taintEnv, sink string) {
	tv := a.eval(pathArg, env)
	if !tv.tainted || tv.neutralized() {
		return
	}
	if pathSanitized(tv) {
		return
	}
	// If the identifier was cleaned+contained in-env, skip
	if id := identName(pathArg); id != "" {
		if cur, ok := env.vars[id]; ok && pathSanitized(cur) {
			return
		}
		if cur, ok := env.vars[id]; ok && cur.weakPrefix {
			tv.weakPrefix = true
		}
	}
	rule, title, desc := "go.path", "Path traversal via tainted filesystem path", "Untrusted input reaches "+sink+" without filepath.Clean plus a prefix/containment check."
	if tv.weakPrefix {
		rule, title, desc = "go.path-prefix-bypass", "Path prefix check without a trailing separator", "strings.HasPrefix without a path separator lets a sibling directory with a longer name escape the base."
	}
	a.taintFinding(call, tv, finding.Finding{
		RuleID:      rule,
		Title:       title,
		Description: desc,
		Severity:    finding.SeverityHigh,
		Category:    finding.CatPath,
		CWE:         "CWE-22",
		OWASP:       "A01:2025-Broken Access Control",
		Remediation: "Clean the path, join it under a fixed base directory, and reject any result that escapes the base.",
		FixSnippet:  "clean := filepath.Clean(filepath.Join(base, user))\nif !strings.HasPrefix(clean, filepath.Clean(base)+string(os.PathSeparator)) { return err }",
	})
}

func (a *analyzer) maybeSSRF(call *ast.CallExpr, urlArg ast.Expr, env *taintEnv, sink string) {
	tv := a.eval(urlArg, env)
	if !tv.tainted || tv.neutralized() || a.fixedHost(urlArg, env) {
		return
	}
	a.taintFinding(call, tv, finding.Finding{
		RuleID:      "go.ssrf",
		Title:       "SSRF via tainted URL",
		Description: "Untrusted input is used as the URL for " + sink + ", allowing the server to be steered at internal hosts.",
		Severity:    finding.SeverityHigh,
		Category:    finding.CatSSRF,
		CWE:         "CWE-918",
		OWASP:       "A01:2025-Broken Access Control",
		Remediation: "Allow-list schemes and hosts, resolve DNS, and block link-local / private ranges before fetching.",
		FixSnippet:  "u, err := url.Parse(raw)\nif err != nil || u.Scheme != \"https\" || !allowedHost(u.Hostname()) { return err }",
	})
}

func (a *analyzer) taintFinding(call *ast.CallExpr, tv taintVal, f finding.Finding) {
	line := lineOf(a.fset, call.Pos())
	f.File = a.path
	f.Line = line
	f.Column = colOf(a.fset, call.Pos())
	f.Snippet = a.snippet(line)
	trace := append([]finding.TraceStep{}, tv.steps...)
	trace = append(trace, a.step(call.Pos(), finding.TraceSink, f.Title))
	f.Trace = dedupTrace(trace)
	a.add(f)
}

func dedupTrace(steps []finding.TraceStep) []finding.TraceStep {
	seen := map[string]bool{}
	out := make([]finding.TraceStep, 0, len(steps))
	for _, s := range steps {
		k := string(s.Kind) + ":" + itoa(s.Line) + ":" + s.Message
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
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
