package golang

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/taintir"
)

var stdNames = map[string]string{
	"os/exec": "exec", "net/http": "http", "os": "os", "io": "io", "io/ioutil": "ioutil",
	"path/filepath": "filepath", "path": "path", "html/template": "template", "html": "html",
	"net/url": "url", "fmt": "fmt", "strings": "strings", "strconv": "strconv",
	"crypto/tls": "tls", "encoding/json": "json", "encoding/xml": "xml",
}

// canonicalizeImports rewrites aliased standard library qualifiers so rules
// match `import x "os/exec"` the same way as the plain import.
func canonicalizeImports(f *ast.File) {
	alias := map[string]string{}
	for _, imp := range f.Imports {
		if imp.Name == nil {
			continue
		}
		if want, ok := stdNames[strings.Trim(imp.Path.Value, `"`)]; ok && imp.Name.Name != want {
			alias[imp.Name.Name] = want
		}
	}
	if len(alias) == 0 {
		return
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := s.X.(*ast.Ident); ok && id.Obj == nil {
				if want, ok := alias[id.Name]; ok {
					id.Name = want
				}
			}
		}
		return true
	})
}

func isClientType(e ast.Expr) bool {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	return exprString(e) == "http.Client"
}

func isClientValue(e ast.Expr) bool {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}
	if c, ok := e.(*ast.CompositeLit); ok {
		return isClientType(c.Type)
	}
	return exprString(e) == "http.DefaultClient"
}

// collectClients records names declared or assigned as *http.Client.
func collectClients(f *ast.File, out map[string]bool) {
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Field:
			if isClientType(x.Type) {
				for _, name := range x.Names {
					out[name.Name] = true
				}
			}
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if x.Type != nil && isClientType(x.Type) || i < len(x.Values) && isClientValue(x.Values[i]) {
					out[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range x.Rhs {
				if i < len(x.Lhs) && isClientValue(rhs) {
					out[lastSegment(exprString(x.Lhs[i]))] = true
				}
			}
		}
		return true
	})
}

func lastSegment(s string) string {
	return s[strings.LastIndexByte(s, '.')+1:]
}

func (a *analyzer) isHTTPClient(recv string) bool {
	if recv == "http.DefaultClient" {
		return true
	}
	return a.pkg != nil && recv != "http" && a.pkg.clients[lastSegment(recv)]
}

func rootIdent(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.UnaryExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		default:
			return ""
		}
	}
}

// applyOutParams taints values that a decoder fills through a pointer.
func (a *analyzer) applyOutParams(e ast.Expr, env *taintEnv) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, name := callParts(call)
		var src taintVal
		var dst ast.Expr
		switch {
		case name == "Decode" && len(call.Args) == 1:
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if dec, ok := sel.X.(*ast.CallExpr); ok && len(dec.Args) > 0 {
					src = a.eval(dec.Args[0], env)
				} else if id := identName(sel.X); id != "" {
					src = env.vars[id]
				}
				dst = call.Args[0]
			}
		case name == "Unmarshal" && (recv == "json" || recv == "xml" || recv == "yaml") && len(call.Args) == 2:
			src, dst = a.eval(call.Args[0], env), call.Args[1]
		case (recv == "c" || recv == "ctx") && len(call.Args) >= 1 &&
			(name == "Bind" || name == "BindJSON" || name == "ShouldBind" || name == "ShouldBindJSON" || name == "ShouldBindQuery" || name == "BodyParser"):
			src = taintVal{tainted: true, steps: []finding.TraceStep{a.step(call.Pos(), finding.TraceSource, "untrusted request body")}}
			dst = call.Args[0]
		}
		if id := rootIdent(dst); src.tainted && id != "" {
			src.steps = append(append([]finding.TraceStep{}, src.steps...), a.step(call.Pos(), finding.TracePropagation, "decoded into "+id))
			env.vars[id] = src
		}
		return true
	})
}

// walkClosure analyzes a function literal with the variables it captures and
// returns what it returns.
func (a *analyzer) walkClosure(lit *ast.FuncLit, args []taintVal, env *taintEnv, fn *ast.FuncDecl) taintVal {
	if a.closureDepth >= 3 {
		return taintVal{}
	}
	a.closureDepth++
	defer func() { a.closureDepth-- }()
	inner := env.clone()
	i := 0
	if lit.Type.Params != nil {
		for _, field := range lit.Type.Params.List {
			for _, name := range field.Names {
				delete(inner.vars, name.Name)
				if i < len(args) {
					inner.vars[name.Name] = args[i]
				}
				i++
			}
		}
	}
	saved := a.retTaint
	a.retTaint = taintVal{}
	a.walkBlock(lit.Body, inner, fn)
	ret := a.retTaint
	a.retTaint = saved
	return ret
}

// leading returns the constant text a string expression starts with.
func (a *analyzer) leading(e ast.Expr, env *taintEnv) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		s, _ := isStringLit(x)
		return s
	case *ast.ParenExpr:
		return a.leading(x.X, env)
	case *ast.Ident:
		return env.vars[x.Name].prefix
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			p := a.leading(x.X, env)
			if lit, ok := isStringLit(x.X); ok {
				return lit + a.leading(x.Y, env)
			}
			return p
		}
	case *ast.CallExpr:
		if recv, name := callParts(x); recv == "fmt" && name == "Sprintf" && len(x.Args) > 0 {
			f, _ := isStringLit(x.Args[0])
			f, _, _ = strings.Cut(f, "%")
			return f
		}
	}
	return ""
}

func (a *analyzer) sameOrigin(e ast.Expr, env *taintEnv) bool {
	return taintir.SameOriginPrefix(a.leading(e, env))
}

func (a *analyzer) fixedHost(e ast.Expr, env *taintEnv) bool {
	p := a.leading(e, env)
	return strings.Contains(p, "://") && taintir.FixedHostPrefix(p)
}

// flowFor derives the evidence behind a traced finding.
func flowFor(trace []finding.TraceStep) *finding.FlowEvidence {
	f := &finding.FlowEvidence{Analysis: "taint", SourceTrust: "unknown", ParseOK: true}
	for _, s := range trace {
		if s.Kind != finding.TraceSource {
			continue
		}
		if s.Message == "environment variable" || s.Message == "process arguments" {
			if f.SourceTrust == "unknown" {
				f.SourceTrust, f.SourceKind = "operator", s.Message
			}
			continue
		}
		f.SourceTrust, f.SourceKind = "remote", s.Message
	}
	return f
}

// provable lists rules whose match is itself proof of a bad setting.
var provable = map[string]bool{
	"go.tls-skip-verify": true, "go.tls-min-version": true, "go.insecure-cookie": true,
	"go.jwt-unverified": true, "go.jwt-hardcoded-secret": true, "go.jwt-alg-none": true,
	"go.world-writable": true,
}
