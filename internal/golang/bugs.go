package golang

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
)

func (a *analyzer) analyzeBugs(fn *ast.FuncDecl) {
	if fn.Body == nil {
		return
	}
	a.findDeferInLoop(fn)
	a.findUncancelledContext(fn)
	a.findHandlerGoroutineLeak(fn)
	a.findWeakRand(fn)
	a.findUncheckedErrors(fn)
}

func (a *analyzer) findDeferInLoop(fn *ast.FuncDecl) {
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
			// nested functions have their own defer scope
			if _, ok := m.(*ast.FuncLit); ok {
				return false
			}
			d, ok := m.(*ast.DeferStmt)
			if !ok {
				return true
			}
			line := lineOf(a.fset, d.Pos())
			a.add(finding.Finding{
				RuleID:      "go.defer-in-loop",
				Title:       "defer inside a loop",
				Description: "Deferred calls run when the function returns, not when the loop iteration ends. Files, locks, and connections accumulate until the function exits.",
				Severity:    finding.SeverityMedium,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatLeak,
				CWE:         "CWE-404",
				File:        a.path,
				Line:        line,
				Column:      colOf(a.fset, d.Pos()),
				Remediation: "Close resources at the end of each iteration, or move the loop body into a helper function so defer runs per item.",
				FixSnippet:  "for _, p := range paths {\n    if err := handle(p); err != nil { return err }\n}\nfunc handle(p string) error {\n    f, err := os.Open(p)\n    if err != nil { return err }\n    defer f.Close()\n    return nil\n}",
			})
			return true
		})
		return true
	})
}

func (a *analyzer) findUncancelledContext(fn *ast.FuncDecl) {
	type pending struct {
		cancel string
		pos    token.Pos
		kind   string
	}
	var created []pending
	called := map[string]bool{}
	returned := map[string]bool{}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if lit, ok := n.(*ast.FuncLit); ok && lit != nil {
			// still scan nested funcs separately via outer Inspect of file? we'll Inspect nested too
		}
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Rhs) != 1 {
				return true
			}
			call, ok := s.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			recv, name := callParts(call)
			if recv == "context" && (name == "WithCancel" || name == "WithTimeout" || name == "WithDeadline") {
				if len(s.Lhs) >= 2 {
					cname := identName(s.Lhs[1])
					if cname == "" || cname == "_" {
						created = append(created, pending{cancel: "_", pos: s.Pos(), kind: name})
					} else {
						created = append(created, pending{cancel: cname, pos: s.Pos(), kind: name})
					}
				}
			}
		case *ast.CallExpr:
			if id, ok := s.Fun.(*ast.Ident); ok {
				called[id.Name] = true
			}
		case *ast.DeferStmt:
			if id, ok := s.Call.Fun.(*ast.Ident); ok {
				called[id.Name] = true
			}
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				if id, ok := r.(*ast.Ident); ok {
					returned[id.Name] = true
				}
			}
		}
		return true
	})

	for _, p := range created {
		if p.cancel == "_" || (!called[p.cancel] && !returned[p.cancel]) {
			line := lineOf(a.fset, p.pos)
			a.add(finding.Finding{
				RuleID:      "go.context-leak",
				Title:       "context." + p.kind + " cancel function is never called",
				Description: "The cancel function returned by context." + p.kind + " must be called to release the timer and parent references. Ignoring it leaks resources until the parent is done.",
				Severity:    finding.SeverityMedium,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatLeak,
				CWE:         "CWE-404",
				File:        a.path,
				Line:        line,
				Remediation: "defer cancel() immediately after creating the context, unless the cancel func is returned to the caller.",
				FixSnippet:  "ctx, cancel := context.WithTimeout(parent, 5*time.Second)\ndefer cancel()",
			})
		}
	}
}

func (a *analyzer) findHandlerGoroutineLeak(fn *ast.FuncDecl) {
	if !isHTTPHandler(fn) {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		g, ok := n.(*ast.GoStmt)
		if !ok {
			return true
		}
		lit, ok := g.Call.Fun.(*ast.FuncLit)
		if !ok {
			return true
		}
		if hasInfiniteLoop(lit.Body) && !mentionsDone(lit.Body) {
			line := lineOf(a.fset, g.Pos())
			a.add(finding.Finding{
				RuleID:      "go.goroutine-leak",
				Title:       "goroutine in HTTP handler loops without cancellation",
				Description: "A goroutine started from an HTTP handler runs an infinite loop and never selects on context cancellation. The goroutine outlives the request.",
				Severity:    finding.SeverityHigh,
				Confidence:  finding.ConfidenceMedium,
				Category:    finding.CatConcurrency,
				CWE:         "CWE-404",
				File:        a.path,
				Line:        line,
				Remediation: "Tie background work to r.Context() and return when ctx.Done() is closed.",
				FixSnippet:  "go func() {\n    for {\n        select {\n        case <-r.Context().Done():\n            return\n        case <-tick:\n            work()\n        }\n    }\n}()",
			})
		}
		return true
	})
}

func isHTTPHandler(fn *ast.FuncDecl) bool {
	if fn.Type == nil || fn.Type.Params == nil {
		return false
	}
	hasW, hasR := false, false
	for _, p := range fn.Type.Params.List {
		t := exprString(p.Type)
		if strings.Contains(t, "ResponseWriter") {
			hasW = true
		}
		if strings.Contains(t, "Request") {
			hasR = true
		}
	}
	return hasW && hasR
}

func hasInfiniteLoop(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		f, ok := n.(*ast.ForStmt)
		if !ok {
			return true
		}
		if f.Cond == nil && f.Init == nil && f.Post == nil {
			found = true
			return false
		}
		if id, ok := f.Cond.(*ast.Ident); ok && id.Name == "true" {
			found = true
			return false
		}
		return true
	})
	return found
}

func mentionsDone(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if ok && (sel.Sel.Name == "Done" || sel.Sel.Name == "Err") {
			found = true
			return false
		}
		return true
	})
	return found
}

func (a *analyzer) findWeakRand(fn *ast.FuncDecl) {
	if !tokenOrPasswordFunc(fn.Name.Name) {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, name := callParts(call)
		if recv == "rand" && (name == "Int" || name == "Intn" || name == "Int63" || name == "Float64" || name == "Read" || name == "Uint32" || name == "Int31" || name == "Perm" || name == "Shuffle") {
			// crypto/rand also uses rand.Read — distinguish by import alias later; math/rand Read exists too.
			// Flag only if file imports math/rand. Checked at file level via a.usesMathRand.
			if a.importsMathRand() {
				line := lineOf(a.fset, call.Pos())
				a.add(finding.Finding{
					RuleID:      "go.weak-rand",
					Title:       "math/rand used in security-sensitive function",
					Description: "math/rand is predictable. Tokens, keys, passwords, and session IDs must come from crypto/rand.",
					Severity:    finding.SeverityHigh,
					Confidence:  finding.ConfidenceHigh,
					Category:    finding.CatCrypto,
					CWE:         "CWE-338",
					File:        a.path,
					Line:        line,
					Remediation: "Use crypto/rand.Read or crypto/rand.Int for anything security-sensitive.",
					FixSnippet:  "b := make([]byte, 32)\nif _, err := cryptorand.Read(b); err != nil { return err }",
				})
			}
		}
		return true
	})
}

func (a *analyzer) importsMathRand() bool {
	for _, imp := range a.file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		if path == "math/rand" {
			return true
		}
	}
	return false
}

func (a *analyzer) findUncheckedErrors(fn *ast.FuncDecl) {
	writable := map[string]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		if len(as.Rhs) != 1 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, name := callParts(call)
		if recv == "os" && (name == "Create" || name == "OpenFile") && len(as.Lhs) > 0 {
			if id := identName(as.Lhs[0]); id != "" {
				writable[id] = true
			}
		}
		return true
	})

	checkIgnored := func(call *ast.CallExpr, ignored bool) {
		if !ignored {
			return
		}
		recv, name := callParts(call)
		rule, title, sev := "", "", finding.SeverityMedium
		switch {
		case name == "Commit" && recv != "":
			rule, title = "go.unchecked-commit", "ignored error from tx.Commit()"
			sev = finding.SeverityHigh
		case recv == "os" && name == "WriteFile":
			rule, title = "go.unchecked-writefile", "ignored error from os.WriteFile()"
			sev = finding.SeverityHigh
		case recv == "io" && name == "Copy":
			rule, title = "go.unchecked-copy", "ignored error from io.Copy()"
		case recv == "json" && name == "Unmarshal":
			rule, title = "go.unchecked-unmarshal", "ignored error from json.Unmarshal()"
		case name == "Close":
			id := recv
			if writable[id] {
				rule, title = "go.unchecked-close", "ignored error from Close() on writable file"
				sev = finding.SeverityMedium
			}
		}
		if rule == "" {
			return
		}
		line := lineOf(a.fset, call.Pos())
		a.add(finding.Finding{
			RuleID:      rule,
			Title:       title,
			Description: "The error return is discarded. Failures here silently drop data or leave transactions uncommitted.",
			Severity:    sev,
			Confidence:  finding.ConfidenceHigh,
			Category:    finding.CatError,
			CWE:         "CWE-252",
			File:        a.path,
			Line:        line,
			Remediation: "Check the error and abort or log the failure.",
			FixSnippet:  "if err := call(); err != nil {\n    return err\n}",
		})
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.ExprStmt:
			if call, ok := s.X.(*ast.CallExpr); ok {
				checkIgnored(call, true)
			}
		case *ast.AssignStmt:
			if len(s.Rhs) != 1 {
				return true
			}
			call, ok := s.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			ignored := false
			if len(s.Lhs) == 1 && identName(s.Lhs[0]) == "_" {
				ignored = true
			}
			if len(s.Lhs) >= 2 && identName(s.Lhs[len(s.Lhs)-1]) == "_" {
				ignored = true
			}
			checkIgnored(call, ignored)
		}
		return true
	})
}

func (a *analyzer) analyzeFileLevel() {
	a.findSlowloris()
	a.findTLSAndCrypto()
}

func (a *analyzer) findSlowloris() {
	ast.Inspect(a.file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			recv, name := callParts(x)
			if recv == "http" && (name == "ListenAndServe" || name == "ListenAndServeTLS") {
				line := lineOf(a.fset, x.Pos())
				a.add(finding.Finding{
					RuleID:      "go.slowloris",
					Title:       "http." + name + " has no header/read timeout",
					Description: "The convenience ListenAndServe helpers use DefaultServeMux and a server with no ReadHeaderTimeout, leaving the process open to Slowloris connection exhaustion.",
					Severity:    finding.SeverityHigh,
					Confidence:  finding.ConfidenceHigh,
					Category:    finding.CatDoS,
					CWE:         "CWE-400",
					File:        a.path,
					Line:        line,
					Remediation: "Construct an http.Server with ReadHeaderTimeout (and ReadTimeout/IdleTimeout) and call ListenAndServe on it.",
					FixSnippet:  "srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second}\nreturn srv.ListenAndServe()",
				})
			}
		case *ast.CompositeLit:
			t := exprString(x.Type)
			if t != "http.Server" {
				return true
			}
			hasHeader, hasRead := false, false
			for _, elt := range x.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				switch identName(kv.Key) {
				case "ReadHeaderTimeout":
					hasHeader = true
				case "ReadTimeout":
					hasRead = true
				}
			}
			if !hasHeader && !hasRead {
				line := lineOf(a.fset, x.Pos())
				a.add(finding.Finding{
					RuleID:      "go.slowloris",
					Title:       "http.Server missing ReadHeaderTimeout/ReadTimeout",
					Description: "Without a read header timeout, slow clients can hold connections open and exhaust server resources (Slowloris).",
					Severity:    finding.SeverityHigh,
					Confidence:  finding.ConfidenceHigh,
					Category:    finding.CatDoS,
					CWE:         "CWE-400",
					File:        a.path,
					Line:        line,
					Remediation: "Set ReadHeaderTimeout to a few seconds on every public http.Server.",
					FixSnippet:  "ReadHeaderTimeout: 5 * time.Second,",
				})
			}
		}
		return true
	})
}

func (a *analyzer) findTLSAndCrypto() {
	for _, imp := range a.file.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		switch path {
		case "crypto/md5", "crypto/sha1", "crypto/des", "crypto/rc4":
			line := lineOf(a.fset, imp.Pos())
			a.add(finding.Finding{
				RuleID:      "go.weak-crypto",
				Title:       "weak cryptographic package " + path,
				Description: path + " is broken or obsolete for security use (collisions, short keys, or biased keystream).",
				Severity:    finding.SeverityHigh,
				Confidence:  finding.ConfidenceHigh,
				Category:    finding.CatCrypto,
				CWE:         "CWE-327",
				File:        a.path,
				Line:        line,
				Remediation: "Use SHA-256/SHA-3, AES-GCM, and crypto/rand. MD5/SHA-1 are acceptable only for non-security checksums — and even then prefer SHA-256.",
				FixSnippet:  "sum := sha256.Sum256(data)",
			})
		}
	}

	ast.Inspect(a.file, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		t := exprString(cl.Type)
		if t != "tls.Config" {
			return true
		}
		for _, elt := range cl.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key := identName(kv.Key)
			if key == "InsecureSkipVerify" {
				if id, ok := kv.Value.(*ast.Ident); ok && id.Name == "true" {
					line := lineOf(a.fset, kv.Pos())
					a.add(finding.Finding{
						RuleID:      "go.tls-skip-verify",
						Title:       "TLS InsecureSkipVerify enabled",
						Description: "Certificate verification is disabled, so any MITM can impersonate the peer.",
						Severity:    finding.SeverityCritical,
						Confidence:  finding.ConfidenceHigh,
						Category:    finding.CatCrypto,
						CWE:         "CWE-295",
						File:        a.path,
						Line:        line,
						Remediation: "Leave InsecureSkipVerify false and supply RootCAs if you use a private CA.",
						FixSnippet:  "tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}",
					})
				}
			}
			if key == "MinVersion" {
				if isWeakTLSVersion(kv.Value) {
					line := lineOf(a.fset, kv.Pos())
					a.add(finding.Finding{
						RuleID:      "go.tls-min-version",
						Title:       "TLS MinVersion below TLS 1.2",
						Description: "TLS 1.0 and 1.1 are deprecated and vulnerable to downgrade and legacy cipher attacks.",
						Severity:    finding.SeverityHigh,
						Confidence:  finding.ConfidenceHigh,
						Category:    finding.CatCrypto,
						CWE:         "CWE-327",
						File:        a.path,
						Line:        line,
						Remediation: "Set MinVersion to tls.VersionTLS12 or tls.VersionTLS13.",
						FixSnippet:  "MinVersion: tls.VersionTLS12,",
					})
				}
			}
		}
		return true
	})
}

func isWeakTLSVersion(e ast.Expr) bool {
	s := exprString(e)
	switch s {
	case "tls.VersionTLS10", "tls.VersionTLS11", "tls.VersionSSL30",
		"VersionTLS10", "VersionTLS11", "VersionSSL30":
		return true
	}
	if lit, ok := e.(*ast.BasicLit); ok {
		switch lit.Value {
		case "0x0301", "0x0302", "769", "770":
			return true
		}
	}
	return false
}
