package golang

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
)

func (a *analyzer) analyzeDeepFile() {
	a.findUnboundedClients()
	a.findJWTAndSecrets()
	a.findWorldWritable()
	a.findInsecureCookies()
}

func (a *analyzer) analyzeDeepFunc(fn *ast.FuncDecl) {
	if fn.Body == nil {
		a.findMutexCopy(fn)
		return
	}
	a.findMutexCopy(fn)
	a.findTimeAfterInLoop(fn)
}

func (a *analyzer) findTimeAfterInLoop(fn *ast.FuncDecl) {
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		var body *ast.BlockStmt
		switch s := n.(type) {
		case *ast.ForStmt:
			body = s.Body
		case *ast.RangeStmt:
			body = s.Body
		default:
			return true
		}
		ast.Inspect(body, func(m ast.Node) bool {
			sel, ok := m.(*ast.SelectStmt)
			if !ok {
				return true
			}
			ast.Inspect(sel, func(k ast.Node) bool {
				call, ok := k.(*ast.CallExpr)
				if !ok {
					return true
				}
				recv, name := callParts(call)
				if recv == "time" && name == "After" {
					line := lineOf(a.fset, call.Pos())
					a.add(finding.Finding{
						RuleID:      "go.time-after-loop",
						Title:       "time.After used inside a for/select loop",
						Description: "time.After allocates a timer that is not recovered until it fires. In a hot loop this leaks timers and memory. Use time.NewTimer and Reset/Stop.",
						Severity:    finding.SeverityMedium,
						Confidence:  finding.ConfidenceHigh,
						Category:    finding.CatLeak,
						CWE:         "CWE-404",
						File:        a.path,
						Line:        line,
						Remediation: "Create a single time.Timer outside the loop, or Stop the timer when the select takes another branch.",
						FixSnippet:  "timer := time.NewTimer(d)\ndefer timer.Stop()\nfor {\n    select {\n    case <-timer.C:\n        timer.Reset(d)\n    case <-ctx.Done():\n        return\n    }\n}",
					})
				}
				return true
			})
			return true
		})
		return true
	})
}

func (a *analyzer) findMutexCopy(fn *ast.FuncDecl) {
	check := func(fields *ast.FieldList, kind string) {
		if fields == nil {
			return
		}
		for _, f := range fields.List {
			if isCopiedSyncType(f.Type) {
				line := lineOf(a.fset, f.Pos())
				a.add(finding.Finding{
					RuleID:      "go.mutex-copy",
					Title:       "sync primitive copied by value in " + kind,
					Description: "sync.Mutex, sync.RWMutex, and sync.WaitGroup must not be copied. Pass a pointer or embed a pointer.",
					Severity:    finding.SeverityHigh,
					Confidence:  finding.ConfidenceHigh,
					Category:    finding.CatConcurrency,
					CWE:         "CWE-362",
					File:        a.path,
					Line:        line,
					Remediation: "Change the parameter or receiver to a pointer (*sync.Mutex).",
					FixSnippet:  "func (s *Server) Lock() { s.mu.Lock() }",
				})
			}
		}
	}
	if fn.Type != nil {
		check(fn.Type.Params, "parameter")
	}
	check(fn.Recv, "receiver")
}

func isCopiedSyncType(e ast.Expr) bool {
	// Pointer is fine.
	if _, ok := e.(*ast.StarExpr); ok {
		return false
	}
	s := exprString(e)
	switch s {
	case "sync.Mutex", "sync.RWMutex", "sync.WaitGroup", "Mutex", "RWMutex", "WaitGroup":
		return true
	}
	return false
}

func (a *analyzer) findUnboundedClients() {
	ast.Inspect(a.file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			recv, name := callParts(x)
			if recv == "http" && (name == "Get" || name == "Post" || name == "Head" || name == "PostForm") {
				line := lineOf(a.fset, x.Pos())
				a.add(finding.Finding{
					RuleID:      "go.http-no-timeout",
					Title:       "http." + name + " uses DefaultClient with no timeout",
					Description: "http.DefaultClient has no Timeout. A hung peer can pin goroutines forever.",
					Severity:    finding.SeverityMedium,
					Confidence:  finding.ConfidenceHigh,
					Category:    finding.CatDoS,
					CWE:         "CWE-400",
					File:        a.path,
					Line:        line,
					Remediation: "Use an http.Client with Timeout, or a request context deadline.",
					FixSnippet:  "client := &http.Client{Timeout: 10 * time.Second}\nresp, err := client.Get(url)",
				})
			}
		case *ast.CompositeLit:
			t := exprString(x.Type)
			if t != "http.Client" {
				return true
			}
			hasTimeout := false
			for _, elt := range x.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if ok && identName(kv.Key) == "Timeout" {
					hasTimeout = true
				}
			}
			if !hasTimeout {
				line := lineOf(a.fset, x.Pos())
				a.add(finding.Finding{
					RuleID:      "go.http-no-timeout",
					Title:       "http.Client missing Timeout",
					Description: "An http.Client without Timeout can block indefinitely on slow or malicious servers.",
					Severity:    finding.SeverityMedium,
					Confidence:  finding.ConfidenceHigh,
					Category:    finding.CatDoS,
					CWE:         "CWE-400",
					File:        a.path,
					Line:        line,
					Remediation: "Set Timeout on every http.Client used for outbound calls.",
					FixSnippet:  "&http.Client{Timeout: 10 * time.Second}",
				})
			}
		}
		return true
	})
}

func (a *analyzer) findInsecureCookies() {
	ast.Inspect(a.file, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		t := exprString(cl.Type)
		if t != "http.Cookie" {
			return true
		}
		httpOnly, secure := false, false
		httpOnlyTrue, secureTrue := false, false
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			switch identName(kv.Key) {
			case "HttpOnly":
				httpOnly = true
				if id, ok := kv.Value.(*ast.Ident); ok && id.Name == "true" {
					httpOnlyTrue = true
				}
			case "Secure":
				secure = true
				if id, ok := kv.Value.(*ast.Ident); ok && id.Name == "true" {
					secureTrue = true
				}
			}
		}
		if !httpOnlyTrue || !secureTrue {
			missing := []string{}
			if !httpOnlyTrue {
				missing = append(missing, "HttpOnly")
			}
			if !secureTrue {
				missing = append(missing, "Secure")
			}
			_ = httpOnly
			_ = secure
			line := lineOf(a.fset, cl.Pos())
			a.add(finding.Finding{
				RuleID:      "go.insecure-cookie",
				Title:       "http.Cookie missing " + strings.Join(missing, " and "),
				Description: "Session cookies without HttpOnly can be stolen via XSS; without Secure they can leak on HTTP.",
				Severity:    finding.SeverityMedium,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatCookie,
				CWE:         "CWE-614",
				OWASP:       "A05:2021-Security Misconfiguration",
				File:        a.path,
				Line:        line,
				Remediation: "Set HttpOnly: true, Secure: true, and SameSite on authentication cookies.",
				FixSnippet:  "http.Cookie{Name: \"sid\", Value: v, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}",
			})
		}
		return true
	})
}

func (a *analyzer) findJWTAndSecrets() {
	ast.Inspect(a.file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, name := callParts(call)
		if name == "ParseUnverified" || strings.HasSuffix(exprString(call.Fun), "ParseUnverified") {
			line := lineOf(a.fset, call.Pos())
			a.add(finding.Finding{
				RuleID:      "go.jwt-unverified",
				Title:       "JWT parsed without signature verification",
				Description: "ParseUnverified accepts any token payload. Attackers can forge claims.",
				Severity:    finding.SeverityCritical,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatJWT,
				CWE:         "CWE-347",
				File:        a.path,
				Line:        line,
				Remediation: "Use Parse with a key function that enforces the expected algorithm and verifies the signature.",
				FixSnippet:  "token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) { return key, nil })",
			})
		}
		if name == "SignedString" && len(call.Args) > 0 {
			if lit, ok := isStringLit(call.Args[0]); ok && lit != "" {
				line := lineOf(a.fset, call.Pos())
				a.add(finding.Finding{
					RuleID:      "go.jwt-hardcoded-secret",
					Title:       "JWT signed with a hardcoded secret",
					Description: "A literal signing key in source can be extracted from the binary or repository.",
					Severity:    finding.SeverityCritical,
					Confidence:  finding.ConfidenceHigh,
					Category:    finding.CatSecret,
					CWE:         "CWE-321",
					File:        a.path,
					Line:        line,
					Remediation: "Load the signing key from a secret manager or environment variable that is not committed.",
					FixSnippet:  "token.SignedString([]byte(os.Getenv(\"JWT_SECRET\")))",
				})
			}
			// []byte("secret")
			if conv, ok := call.Args[0].(*ast.CallExpr); ok {
				if id, ok := conv.Fun.(*ast.Ident); ok && id.Name == "string" {
					// ignore
				}
			}
			if conv, ok := call.Args[0].(*ast.CallExpr); ok {
				if arr, ok := conv.Fun.(*ast.ArrayType); ok && identName(arr.Elt) == "byte" && len(conv.Args) == 1 {
					if lit, ok := isStringLit(conv.Args[0]); ok && lit != "" {
						line := lineOf(a.fset, call.Pos())
						a.add(finding.Finding{
							RuleID:      "go.jwt-hardcoded-secret",
							Title:       "JWT signed with a hardcoded secret",
							Description: "A literal signing key in source can be extracted from the binary or repository.",
							Severity:    finding.SeverityCritical,
							Confidence:  finding.ConfidenceHigh,
							Category:    finding.CatSecret,
							CWE:         "CWE-321",
							File:        a.path,
							Line:        line,
							Remediation: "Load the signing key from a secret manager or environment.",
							FixSnippet:  "token.SignedString([]byte(os.Getenv(\"JWT_SECRET\")))",
						})
					}
				}
			}
		}
		_ = recv
		return true
	})

	// alg: none in string literals
	ast.Inspect(a.file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		v := strings.ToLower(strings.Trim(lit.Value, "`\"'"))
		compact := strings.ReplaceAll(strings.ReplaceAll(v, " ", ""), "\t", "")
		if strings.Contains(compact, "{") && strings.Contains(compact, "alg") && strings.Contains(compact, "none") {
			line := lineOf(a.fset, lit.Pos())
			a.add(finding.Finding{
				RuleID:      "go.jwt-alg-none",
				Title:       "JWT alg none / unsigned token accepted",
				Description: "Accepting alg=none disables signature checks.",
				Severity:    finding.SeverityCritical,
				Confidence:  finding.ConfidenceMedium,
				Category:    finding.CatJWT,
				CWE:         "CWE-347",
				File:        a.path,
				Line:        line,
				Remediation: "Reject unsigned tokens and pin the expected HMAC or RSA algorithm.",
			})
		}
		return true
	})
	ast.Inspect(a.file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if ok && (sel.Sel.Name == "SigningMethodNone" || sel.Sel.Name == "UnsafeAllowNoneSignatureType") {
			line := lineOf(a.fset, sel.Pos())
			a.add(finding.Finding{
				RuleID:      "go.jwt-alg-none",
				Title:       "JWT none algorithm referenced",
				Description: "SigningMethodNone / UnsafeAllowNoneSignatureType disables JWT signatures.",
				Severity:    finding.SeverityCritical,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatJWT,
				CWE:         "CWE-347",
				File:        a.path,
				Line:        line,
				Remediation: "Remove none-algorithm support and verify signatures with a pinned method.",
			})
		}
		return true
	})
}

func (a *analyzer) findWorldWritable() {
	ast.Inspect(a.file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, name := callParts(call)
		if recv != "os" {
			return true
		}
		var permArg ast.Expr
		switch name {
		case "Chmod", "Mkdir", "WriteFile":
			if len(call.Args) >= 2 {
				permArg = call.Args[1]
			}
		case "OpenFile":
			if len(call.Args) >= 3 {
				permArg = call.Args[2]
			}
		case "MkdirAll":
			if len(call.Args) >= 2 {
				permArg = call.Args[1]
			}
		}
		if permArg == nil {
			return true
		}
		if isWorldWritable(permArg) {
			line := lineOf(a.fset, call.Pos())
			a.add(finding.Finding{
				RuleID:      "go.world-writable",
				Title:       "world-writable file permission",
				Description: "Mode 0777/0666 lets any local user modify the file.",
				Severity:    finding.SeverityMedium,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatPath,
				CWE:         "CWE-732",
				File:        a.path,
				Line:        line,
				Remediation: "Use 0600 for files and 0700 for directories unless sharing is required.",
				FixSnippet:  "os.WriteFile(path, data, 0o600)",
			})
		}
		return true
	})
}

func isWorldWritable(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok {
		return false
	}
	v := lit.Value
	v = strings.ReplaceAll(v, "_", "")
	if strings.HasPrefix(v, "0o") || strings.HasPrefix(v, "0O") {
		n, err := strconv.ParseUint(v[2:], 8, 32)
		return err == nil && (n&0o002) != 0 && (n&0o020) != 0
	}
	if strings.HasPrefix(v, "0") && !strings.HasPrefix(v, "0x") && !strings.HasPrefix(v, "0X") {
		n, err := strconv.ParseUint(v, 8, 32)
		if err == nil {
			return n == 0o777 || n == 0o666 || n == 0o776 || n == 0o667
		}
	}
	n, err := strconv.ParseUint(v, 0, 32)
	if err != nil {
		return false
	}
	return n == 0o777 || n == 0o666 || n == 511 || n == 438
}
