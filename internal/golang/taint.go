package golang

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

type taintVal struct {
	tainted      bool
	cleaned      bool
	contained    bool
	weakPrefix   bool
	numeric      bool
	htmlEscaped  bool
	queryEscaped bool
	steps        []finding.TraceStep
	prefix       string
	lit          *ast.FuncLit
}

func (t taintVal) neutralized() bool {
	return t.numeric
}

type taintEnv struct {
	vars map[string]taintVal
}

func newEnv() *taintEnv {
	return &taintEnv{vars: map[string]taintVal{}}
}

func (e *taintEnv) clone() *taintEnv {
	n := newEnv()
	for k, v := range e.vars {
		n.vars[k] = v
	}
	return n
}

func (e *taintEnv) merge(other *taintEnv) {
	for k, v := range other.vars {
		cur, ok := e.vars[k]
		if !ok {
			e.vars[k] = v
			continue
		}
		if v.tainted && !cur.tainted {
			e.vars[k] = v
			continue
		}
		if v.tainted && cur.tainted {
			cur.cleaned = cur.cleaned && v.cleaned
			cur.contained = cur.contained && v.contained
			cur.weakPrefix = cur.weakPrefix || v.weakPrefix
			e.vars[k] = cur
		}
	}
}

type analyzer struct {
	path         string
	src          []byte
	fset         *token.FileSet
	file         *ast.File
	findings     []finding.Finding
	pkg          *pkgContext
	opts         Options
	retTaint     taintVal
	closureDepth int
}

func (a *analyzer) snippet(line int) string {
	return strings.TrimSpace(finding.LineAt(a.src, line))
}

func (a *analyzer) step(pos token.Pos, kind finding.TraceKind, msg string) finding.TraceStep {
	line := lineOf(a.fset, pos)
	return finding.TraceStep{
		File:    a.path,
		Line:    line,
		Column:  colOf(a.fset, pos),
		Kind:    kind,
		Code:    a.snippet(line),
		Message: msg,
	}
}

func (a *analyzer) add(f finding.Finding) {
	if f.File == "" {
		f.File = a.path
	}
	if f.Snippet == "" {
		f.Snippet = a.snippet(f.Line)
	}
	if f.Confidence == "" {
		f.Confidence = finding.ConfidenceHigh
	}
	if f.Flow == nil {
		switch {
		case len(f.Trace) > 0:
			f.Flow = flowFor(f.Trace)
		case provable[f.RuleID]:
			f.Flow = &finding.FlowEvidence{Analysis: "config", SourceTrust: "constant", ParseOK: true}
		}
	}
	a.findings = append(a.findings, f)
}

func (a *analyzer) analyzeFunc(fn *ast.FuncDecl) {
	if fn.Body == nil {
		return
	}
	env := newEnv()
	a.walkBlock(fn.Body, env, fn)
}

func (a *analyzer) walkBlock(block *ast.BlockStmt, env *taintEnv, fn *ast.FuncDecl) {
	if block == nil {
		return
	}
	for _, stmt := range block.List {
		a.walkStmt(stmt, env, fn)
	}
}

func (a *analyzer) walkStmt(stmt ast.Stmt, env *taintEnv, fn *ast.FuncDecl) {
	switch s := stmt.(type) {
	case *ast.AssignStmt:
		for _, rhs := range s.Rhs {
			a.applyOutParams(rhs, env)
		}
		a.handleAssign(s, env)
		for _, rhs := range s.Rhs {
			a.checkExprSinks(rhs, env, fn)
		}
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					tv := a.eval(vs.Values[i], env)
					if name.Name != "_" {
						env.vars[name.Name] = tv
					}
					a.checkExprSinks(vs.Values[i], env, fn)
				}
			}
		}
	case *ast.ExprStmt:
		a.applyOutParams(s.X, env)
		a.checkExprSinks(s.X, env, fn)
	case *ast.IfStmt:
		if s.Init != nil {
			a.walkStmt(s.Init, env, fn)
		}
		a.applyOutParams(s.Cond, env)
		a.markContainment(s.Cond, env)
		a.checkExprSinks(s.Cond, env, fn)
		thenEnv := env.clone()
		a.walkBlock(s.Body, thenEnv, fn)
		elseEnv := env.clone()
		if s.Else != nil {
			a.walkStmt(s.Else, elseEnv, fn)
		}
		env.merge(thenEnv)
		env.merge(elseEnv)
	case *ast.ForStmt:
		if s.Init != nil {
			a.walkStmt(s.Init, env, fn)
		}
		loop := env.clone()
		a.walkBlock(s.Body, loop, fn)
		env.merge(loop)
	case *ast.RangeStmt:
		loop := env.clone()
		if id, ok := s.X.(*ast.Ident); ok {
			if tv, exists := env.vars[id.Name]; exists && tv.tainted {
				if key, ok := s.Key.(*ast.Ident); ok && key.Name != "_" {
					loop.vars[key.Name] = tv
				}
				if val, ok := s.Value.(*ast.Ident); ok && val.Name != "_" {
					loop.vars[val.Name] = tv
				}
			}
		}
		a.walkBlock(s.Body, loop, fn)
		env.merge(loop)
	case *ast.BlockStmt:
		inner := env.clone()
		a.walkBlock(s, inner, fn)
		env.merge(inner)
	case *ast.SwitchStmt:
		if s.Init != nil {
			a.walkStmt(s.Init, env, fn)
		}
		for _, cc := range s.Body.List {
			cl := cc.(*ast.CaseClause)
			cenv := env.clone()
			for _, st := range cl.Body {
				a.walkStmt(st, cenv, fn)
			}
			env.merge(cenv)
		}
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			a.walkStmt(s.Init, env, fn)
		}
		for _, cc := range s.Body.List {
			cl := cc.(*ast.CaseClause)
			cenv := env.clone()
			for _, st := range cl.Body {
				a.walkStmt(st, cenv, fn)
			}
			env.merge(cenv)
		}
	case *ast.ReturnStmt:
		for _, r := range s.Results {
			a.checkExprSinks(r, env, fn)
			tv := a.eval(r, env)
			if tv.tainted {
				a.retTaint = tv
			}
		}
	case *ast.DeferStmt:
		a.checkExprSinks(s.Call, env, fn)
	case *ast.GoStmt:
		a.checkExprSinks(s.Call, env, fn)
	case *ast.LabeledStmt:
		a.walkStmt(s.Stmt, env, fn)
	case *ast.CaseClause:
		for _, st := range s.Body {
			a.walkStmt(st, env, fn)
		}
	}
}

func (a *analyzer) handleAssign(s *ast.AssignStmt, env *taintEnv) {
	for i, lhs := range s.Lhs {
		name := identName(lhs)
		if name == "" || name == "_" {
			continue
		}
		var rhs ast.Expr
		if len(s.Rhs) == 1 && len(s.Lhs) > 1 {
			rhs = s.Rhs[0]
			// multi-value: taint if the call result is tainted (e.g. io.ReadAll)
			tv := a.eval(rhs, env)
			env.vars[name] = tv
			continue
		}
		if i < len(s.Rhs) {
			rhs = s.Rhs[i]
		} else if len(s.Rhs) > 0 {
			rhs = s.Rhs[0]
		}
		if rhs == nil {
			continue
		}
		tv := a.eval(rhs, env)
		tv.prefix = a.leading(rhs, env)
		tv.lit, _ = rhs.(*ast.FuncLit)
		if tv.tainted {
			tv.steps = append(tv.steps, a.step(lhs.Pos(), finding.TracePropagation, "tainted value assigned to "+name))
		}
		env.vars[name] = tv
	}
}

func (a *analyzer) eval(e ast.Expr, env *taintEnv) taintVal {
	if e == nil {
		return taintVal{}
	}
	switch x := e.(type) {
	case *ast.Ident:
		if tv, ok := env.vars[x.Name]; ok {
			return tv
		}
		if x.Name == "os" {
			return taintVal{}
		}
		return taintVal{}
	case *ast.ParenExpr:
		return a.eval(x.X, env)
	case *ast.SelectorExpr:
		// r.Body is a tainted reader
		if x.Sel.Name == "Body" && isRequestRecv(exprString(x.X)) {
			return taintVal{
				tainted: true,
				steps:   []finding.TraceStep{a.step(x.Pos(), finding.TraceSource, "untrusted request body")},
			}
		}
		if x.Sel.Name == "Args" && exprString(x.X) == "os" {
			return taintVal{
				tainted: true,
				steps:   []finding.TraceStep{a.step(x.Pos(), finding.TraceSource, "process arguments")},
			}
		}
		if tv, ok := env.vars[rootIdent(x.X)]; ok && tv.tainted {
			return tv
		}
		return taintVal{}
	case *ast.IndexExpr:
		base := a.eval(x.X, env)
		if base.tainted {
			base.steps = append(base.steps, a.step(x.Pos(), finding.TracePropagation, "indexed tainted value"))
		}
		return base
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			l, r := a.eval(x.X, env), a.eval(x.Y, env)
			if l.tainted || r.tainted {
				steps := append([]finding.TraceStep{}, l.steps...)
				steps = append(steps, r.steps...)
				steps = append(steps, a.step(x.Pos(), finding.TracePropagation, "string concatenation"))
				return taintVal{tainted: true, steps: steps}
			}
		}
		return taintVal{}
	case *ast.CallExpr:
		if _, ok := x.Fun.(*ast.ArrayType); ok && len(x.Args) == 1 {
			return a.eval(x.Args[0], env)
		}
		return a.evalCall(x, env)
	case *ast.StarExpr:
		return a.eval(x.X, env)
	case *ast.UnaryExpr:
		return a.eval(x.X, env)
	case *ast.SliceExpr:
		return a.eval(x.X, env)
	case *ast.TypeAssertExpr:
		return a.eval(x.X, env)
	case *ast.CompositeLit:
		var steps []finding.TraceStep
		tainted := false
		for _, elt := range x.Elts {
			tv := a.eval(elt, env)
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				tv = a.eval(kv.Value, env)
			}
			if tv.tainted {
				tainted = true
				steps = append(steps, tv.steps...)
			}
		}
		return taintVal{tainted: tainted, steps: steps}
	default:
		return taintVal{}
	}
}

func (a *analyzer) evalCall(call *ast.CallExpr, env *taintEnv) taintVal {
	recv, name := callParts(call)

	// Closures bound to a local name
	if recv == "" {
		if v, ok := env.vars[name]; ok && v.lit != nil {
			var args []taintVal
			for _, arg := range call.Args {
				args = append(args, a.eval(arg, env))
			}
			return a.walkClosure(v.lit, args, env, nil)
		}
	}

	// Sources
	if src, ok := a.sourceCall(call, recv, name); ok {
		return src
	}
	if a.extraSource(recv, name) {
		return taintVal{
			tainted: true,
			steps:   []finding.TraceStep{a.step(call.Pos(), finding.TraceSource, "custom taint source "+recv+"."+name)},
		}
	}

	// Numeric / encoding sanitizers neutralize whole classes of injection.
	if recv == "strconv" && (name == "Atoi" || name == "ParseInt" || name == "ParseUint" || name == "ParseFloat" || name == "ParseBool") {
		return taintVal{numeric: true, steps: []finding.TraceStep{a.step(call.Pos(), finding.TraceSanitize, "strconv."+name+" yields a non-injectable value")}}
	}
	if recv == "html" && name == "EscapeString" && len(call.Args) > 0 {
		tv := a.eval(call.Args[0], env)
		if tv.tainted {
			tv.htmlEscaped = true
			tv.steps = append(tv.steps, a.step(call.Pos(), finding.TraceSanitize, "html.EscapeString"))
		}
		return tv
	}
	if recv == "url" && (name == "QueryEscape" || name == "PathEscape") && len(call.Args) > 0 {
		tv := a.eval(call.Args[0], env)
		if tv.tainted {
			tv.queryEscaped = true
			tv.steps = append(tv.steps, a.step(call.Pos(), finding.TraceSanitize, "url."+name))
		}
		return tv
	}

	// Inter-procedural: helper in the same package.
	if tv, ok := a.evalHelperCall(call, env); ok {
		return tv
	}

	// filepath.Clean sanitizes path but does not by itself contain it
	if (recv == "filepath" && name == "Clean") || name == "Clean" && recv == "path" {
		if len(call.Args) > 0 {
			tv := a.eval(call.Args[0], env)
			if tv.tainted {
				tv.cleaned = true
				tv.steps = append(tv.steps, a.step(call.Pos(), finding.TraceSanitize, "filepath.Clean applied"))
			}
			return tv
		}
	}

	// Propagation through formatters / joiners / converters
	propNames := map[string]bool{
		"Sprintf": true, "Sprint": true, "Sprintln": true,
		"Join": true, "Replace": true, "ReplaceAll": true,
		"Trim": true, "TrimSpace": true, "TrimPrefix": true, "TrimSuffix": true,
		"ToLower": true, "ToUpper": true, "Title": true,
		"Repeat": true, "Map": true,
		"Itoa":           false,
		"EncodeToString": true,
		"string":         true,
	}
	if name == "Sprintf" || name == "Sprint" || name == "Join" || name == "Replace" || name == "ReplaceAll" ||
		name == "TrimSpace" || name == "ToLower" || name == "ToUpper" || recv == "fmt" && (name == "Sprintf" || name == "Sprint") ||
		recv == "strings" || recv == "bytes" && (name == "Join" || name == "ReplaceAll") {
		_ = propNames
		var steps []finding.TraceStep
		tainted := false
		cleaned := false
		contained := false
		for _, arg := range call.Args {
			tv := a.eval(arg, env)
			if tv.tainted {
				tainted = true
				cleaned = tv.cleaned
				contained = tv.contained
				steps = append(steps, tv.steps...)
			}
		}
		// receiver methods like tainted.String()
		if recv != "" && recv != "fmt" && recv != "strings" && recv != "bytes" && recv != "path" && recv != "filepath" && recv != "strconv" {
			if tv, ok := env.vars[recv]; ok && tv.tainted {
				tainted = true
				steps = append(steps, tv.steps...)
			}
			// nested: r.URL.Query().Get already handled as source
			tv := a.eval(call.Fun, env)
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				inner := a.eval(sel.X, env)
				if inner.tainted && (name == "Get" || name == "String" || name == "Bytes") {
					tainted = true
					steps = append(steps, inner.steps...)
				}
				_ = tv
			}
		}
		if tainted {
			steps = append(steps, a.step(call.Pos(), finding.TracePropagation, name+" propagates taint"))
			return taintVal{tainted: true, cleaned: cleaned, contained: contained, steps: steps}
		}
	}

	// io.ReadAll / ioutil.ReadAll of tainted body
	if name == "ReadAll" && (recv == "io" || recv == "ioutil") && len(call.Args) > 0 {
		tv := a.eval(call.Args[0], env)
		if tv.tainted {
			tv.steps = append(tv.steps, a.step(call.Pos(), finding.TracePropagation, "read untrusted body"))
			return tv
		}
	}

	// Generic: if any arg tainted and this is a conversion-like call, propagate
	if name == "string" || name == "HTML" || name == "JS" {
		if len(call.Args) > 0 {
			return a.eval(call.Args[0], env)
		}
	}

	// Nested source: r.URL.Query().Get("x")
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if inner, ok := sel.X.(*ast.CallExpr); ok {
			tv := a.evalCall(inner, env)
			if tv.tainted {
				tv.steps = append(tv.steps, a.step(call.Pos(), finding.TracePropagation, name+" on tainted value"))
				return tv
			}
		}
		innerTV := a.eval(sel.X, env)
		if innerTV.tainted && (name == "Get" || name == "Values" || name == "String") {
			innerTV.steps = append(innerTV.steps, a.step(call.Pos(), finding.TracePropagation, name+" on tainted value"))
			return innerTV
		}
	}

	return taintVal{}
}

func (a *analyzer) sourceCall(call *ast.CallExpr, recv, name string) (taintVal, bool) {
	mark := func(msg string) taintVal {
		return taintVal{
			tainted: true,
			steps:   []finding.TraceStep{a.step(call.Pos(), finding.TraceSource, msg)},
		}
	}

	if recv == "chi" && name == "URLParam" || recv == "mux" && name == "Vars" {
		return mark("untrusted route parameter"), true
	}

	switch name {
	case "FormValue", "PostFormValue", "PathValue":
		if isRequestRecv(recv) || recv == "c" || strings.HasSuffix(recv, "Request") {
			return mark("untrusted " + name), true
		}
		// still treat FormValue/PathValue as sources — distinctive names
		if name == "FormValue" || name == "PathValue" || name == "PostFormValue" {
			return mark("untrusted " + name), true
		}
	case "Query", "Param", "QueryParam", "DefaultQuery", "GetHeader", "PostForm":
		// Gin/Echo/Fiber: c.Query("id"), c.Param("id")
		if recv == "c" || recv == "ctx" || strings.HasPrefix(recv, "c.") {
			return mark("untrusted framework " + name), true
		}
		if name == "Query" && (strings.HasSuffix(recv, "URL") || recv == "r.URL") {
			return mark("untrusted query string"), true
		}
	case "Get":
		// r.Header.Get / r.URL.Query().Get handled via nested; Header.Get:
		if strings.HasSuffix(recv, "Header") || strings.HasSuffix(recv, ".Header") {
			return mark("untrusted header"), true
		}
		if recv == "r" || recv == "req" {
			// unlikely
		}
	case "Getenv":
		if recv == "os" {
			return mark("environment variable"), true
		}
	}

	// r.URL.Query
	if name == "Query" && (recv == "r.URL" || strings.HasSuffix(recv, ".URL")) {
		return mark("untrusted query string"), true
	}

	// Header.Get already covered. Also: r.Header.Get via recv r.Header
	if name == "Get" && (recv == "r.Header" || strings.HasSuffix(recv, ".Header") || recv == "Header") {
		return mark("untrusted header"), true
	}

	return taintVal{}, false
}

func (a *analyzer) markContainment(cond ast.Expr, env *taintEnv) {
	ast.Inspect(cond, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		recv, name := callParts(call)
		if name == "IsLocal" && recv == "filepath" && len(call.Args) == 1 {
			if id := identName(call.Args[0]); id != "" {
				tv := env.vars[id]
				tv.cleaned, tv.contained = true, true
				env.vars[id] = tv
			}
		}
		if (name == "HasPrefix" || name == "Contains") && len(call.Args) == 2 {
			if lit, ok := isStringLit(call.Args[1]); ok && (lit == ".." || lit == "../" || lit == ".."+string(filepathSeparator())) {
				if id := identName(call.Args[0]); id != "" {
					tv := env.vars[id]
					tv.contained = true
					env.vars[id] = tv
				}
			}
		}
		if name == "HasPrefix" && (recv == "strings" || recv == "") {
			if len(call.Args) == 2 && prefixHasSep(call.Args[1], env) {
				a.markContainedExpr(call.Args[0], env)
			} else if len(call.Args) >= 1 {
				a.markWeakPrefix(call.Args[0], env)
			}
			return true
		}
		if name == "Rel" && (recv == "filepath" || recv == "path" || recv == "") {
			// Rel is only containment when the caller rejects ".." results.
			return true
		}
		if name == "HasSuffix" {
			return true
		}
		return true
	})
}

func (a *analyzer) markContainedExpr(e ast.Expr, env *taintEnv) {
	switch x := e.(type) {
	case *ast.Ident:
		a.markContainedName(x.Name, env)
	case *ast.CallExpr:
		recv, name := callParts(x)
		if name == "Clean" && (recv == "filepath" || recv == "path") && len(x.Args) > 0 {
			a.markContainedExpr(x.Args[0], env)
			if id := identName(x.Args[0]); id != "" {
				tv := env.vars[id]
				tv.cleaned = true
				tv.contained = true
				env.vars[id] = tv
			}
		}
		for _, arg := range x.Args {
			a.markContainedExpr(arg, env)
		}
	case *ast.BinaryExpr:
		a.markContainedExpr(x.X, env)
		a.markContainedExpr(x.Y, env)
	}
}

func filepathSeparator() byte { return '/' }

func prefixHasSep(e ast.Expr, env *taintEnv) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		if s, ok := isStringLit(x); ok {
			return strings.HasSuffix(s, "/") || strings.HasSuffix(s, "\\")
		}
	case *ast.BinaryExpr:
		if x.Op.String() == "+" {
			return prefixHasSep(x.Y, env) || prefixHasSep(x.X, env)
		}
	case *ast.CallExpr:
		_, name := callParts(x)
		if name == "Clean" && len(x.Args) > 0 {
			return prefixHasSep(x.Args[0], env)
		}
	case *ast.Ident:
		// base + string(os.PathSeparator) is a BinaryExpr, not an ident
	}
	txt := exprString(e)
	return strings.Contains(txt, "PathSeparator") || strings.Contains(txt, "Separator")
}

func (a *analyzer) markWeakPrefix(e ast.Expr, env *taintEnv) {
	id := identName(e)
	if id == "" {
		if c, ok := e.(*ast.CallExpr); ok && len(c.Args) > 0 {
			id = identName(c.Args[0])
		}
	}
	if id == "" {
		return
	}
	tv := env.vars[id]
	tv.weakPrefix = true
	env.vars[id] = tv
}

func (a *analyzer) markContainedName(name string, env *taintEnv) {
	if name == "" {
		return
	}
	tv, ok := env.vars[name]
	if !ok {
		return
	}
	tv.contained = true
	env.vars[name] = tv
}

func pathSanitized(tv taintVal) bool {
	return tv.tainted && tv.cleaned && tv.contained
}
