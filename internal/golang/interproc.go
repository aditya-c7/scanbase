package golang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

type parsedFile struct {
	path string
	src  []byte
	file *ast.File
	fset *token.FileSet
}

type funcSummary struct {
	name       string
	params     []string
	retSource  taintVal
	retFrom    []bool
	paramSinks [][]finding.Finding
}

type pkgContext struct {
	summaries map[string]*funcSummary
	clients   map[string]bool
}

type SourceFile struct {
	Path string
	Src  []byte
}

// AnalyzePackage runs intra- and inter-procedural analysis on a Go package.
func AnalyzePackage(files []SourceFile, opts Options) []finding.Finding {
	if len(files) == 0 {
		return nil
	}
	parsed := make([]parsedFile, 0, len(files))
	for _, sf := range files {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, sf.Path, sf.Src, parser.ParseComments)
		if f == nil {
			_ = err
			continue
		}
		canonicalizeImports(f)
		parsed = append(parsed, parsedFile{path: sf.Path, src: sf.Src, file: f, fset: fset})
	}
	pkg := &pkgContext{summaries: map[string]*funcSummary{}, clients: map[string]bool{}}
	for _, pf := range parsed {
		collectClients(pf.file, pkg.clients)
	}
	funcs := collectFuncs(parsed)

	// Fixed-point summaries so helpers can call helpers.
	for round := 0; round < 6; round++ {
		changed := false
		for _, fi := range funcs {
			sum := computeSummary(fi, pkg, opts)
			prev := pkg.summaries[fi.key]
			if !summaryEqual(prev, sum) {
				pkg.summaries[fi.key] = sum
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	var out []finding.Finding
	for _, pf := range parsed {
		a := &analyzer{path: pf.path, src: pf.src, fset: pf.fset, file: pf.file, pkg: pkg, opts: opts}
		a.analyzeFileLevel()
		a.analyzeDeepFile()
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			a.retTaint = taintVal{}
			a.analyzeFunc(fn)
			a.analyzeBugs(fn)
			a.analyzeDeepFunc(fn)
		}
		out = append(out, filterIgnored(a.findings, finding.Lines(pf.src))...)
	}
	return finding.Dedup(out)
}

type funcRef struct {
	key  string
	decl *ast.FuncDecl
	pf   parsedFile
}

func collectFuncs(parsed []parsedFile) []funcRef {
	var out []funcRef
	for _, pf := range parsed {
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			out = append(out, funcRef{key: funcKey(fn), decl: fn, pf: pf})
		}
	}
	return out
}

func funcKey(fn *ast.FuncDecl) string {
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		return recvTypeName(fn.Recv.List[0].Type) + "." + fn.Name.Name
	}
	return fn.Name.Name
}

func recvTypeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return recvTypeName(x.X)
	default:
		return exprString(e)
	}
}

func paramNames(fn *ast.FuncDecl) []string {
	var names []string
	if fn.Type == nil || fn.Type.Params == nil {
		return names
	}
	for _, p := range fn.Type.Params.List {
		if len(p.Names) == 0 {
			names = append(names, "")
			continue
		}
		for _, n := range p.Names {
			names = append(names, n.Name)
		}
	}
	return names
}

func computeSummary(fi funcRef, pkg *pkgContext, opts Options) *funcSummary {
	params := paramNames(fi.decl)
	sum := &funcSummary{
		name:       fi.key,
		params:     params,
		retFrom:    make([]bool, len(params)),
		paramSinks: make([][]finding.Finding, len(params)),
	}

	// Does the function introduce taint and return it?
	{
		a := &analyzer{path: fi.pf.path, src: fi.pf.src, fset: fi.pf.fset, file: fi.pf.file, pkg: pkg, opts: opts}
		env := newEnv()
		a.walkBlock(fi.decl.Body, env, fi.decl)
		sum.retSource = a.retTaint
	}

	for i, p := range params {
		if p == "" || p == "_" {
			continue
		}
		a := &analyzer{path: fi.pf.path, src: fi.pf.src, fset: fi.pf.fset, file: fi.pf.file, pkg: pkg, opts: opts}
		env := newEnv()
		env.vars[p] = taintVal{
			tainted: true,
			steps: []finding.TraceStep{{
				File:    fi.pf.path,
				Line:    lineOf(fi.pf.fset, fi.decl.Pos()),
				Kind:    finding.TracePropagation,
				Code:    strings.TrimSpace(finding.LineAt(fi.pf.src, lineOf(fi.pf.fset, fi.decl.Pos()))),
				Message: "parameter " + p + " of " + fi.key,
			}},
		}
		a.walkBlock(fi.decl.Body, env, fi.decl)
		sum.retFrom[i] = a.retTaint.tainted
		sum.paramSinks[i] = taintFindings(a.findings)
	}
	return sum
}

func taintFindings(fs []finding.Finding) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if len(f.Trace) > 0 {
			out = append(out, f)
		}
	}
	return out
}

func summaryEqual(a, b *funcSummary) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.retSource.tainted != b.retSource.tainted {
		return false
	}
	if len(a.retFrom) != len(b.retFrom) {
		return false
	}
	for i := range a.retFrom {
		if a.retFrom[i] != b.retFrom[i] {
			return false
		}
		if len(a.paramSinks[i]) != len(b.paramSinks[i]) {
			return false
		}
	}
	return true
}

func (a *analyzer) lookupSummary(call *ast.CallExpr) *funcSummary {
	if a.pkg == nil {
		return nil
	}
	recv, name := callParts(call)
	if name == "" {
		return nil
	}
	if recv == "" {
		return a.pkg.summaries[name]
	}
	// method call: try Type.Method via variable is unknown; try any *.name and recv.Name
	if s, ok := a.pkg.summaries[recv+"."+name]; ok {
		return s
	}
	// Fall back to method name match if unique
	var found *funcSummary
	n := 0
	for k, s := range a.pkg.summaries {
		if strings.HasSuffix(k, "."+name) {
			found = s
			n++
		}
	}
	if n == 1 {
		return found
	}
	return a.pkg.summaries[name]
}

func (a *analyzer) evalHelperCall(call *ast.CallExpr, env *taintEnv) (taintVal, bool) {
	sum := a.lookupSummary(call)
	if sum == nil {
		return taintVal{}, false
	}
	if sum.retSource.tainted {
		tv := sum.retSource
		tv.steps = append(append([]finding.TraceStep{}, tv.steps...), a.step(call.Pos(), finding.TracePropagation, "returned from "+sum.name))
		return tv, true
	}
	for i, arg := range call.Args {
		if i >= len(sum.retFrom) || !sum.retFrom[i] {
			continue
		}
		tv := a.eval(arg, env)
		if tv.tainted {
			tv.steps = append(tv.steps, a.step(call.Pos(), finding.TracePropagation, "passed through "+sum.name))
			return tv, true
		}
	}
	return taintVal{}, false
}

func (a *analyzer) checkHelperSink(call *ast.CallExpr, env *taintEnv) {
	sum := a.lookupSummary(call)
	if sum == nil {
		return
	}
	for i, arg := range call.Args {
		if i >= len(sum.paramSinks) {
			break
		}
		tv := a.eval(arg, env)
		if !tv.tainted || tv.neutralized() {
			continue
		}
		for _, hf := range sum.paramSinks[i] {
			f := hf
			trace := append([]finding.TraceStep{}, tv.steps...)
			trace = append(trace, a.step(call.Pos(), finding.TracePropagation, "argument passed to "+sum.name))
			trace = append(trace, hf.Trace...)
			f.Trace = dedupTrace(trace)
			f.Flow = flowFor(f.Trace)
			f.Flow.CrossFunction = true
			// Keep the sink location as the finding site (inside the helper).
			a.add(f)
		}
	}
}

// Analyze parses a single Go file (package of one).
func Analyze(path string, src []byte) []finding.Finding {
	return AnalyzeWithOptions(path, src, Options{})
}

// AnalyzeWithOptions parses one file with extra sources/sinks.
func AnalyzeWithOptions(path string, src []byte, opts Options) []finding.Finding {
	return AnalyzePackage([]SourceFile{{Path: path, Src: src}}, opts)
}

// GroupByDir groups Go files by directory for package analysis.
func GroupByDir(files []SourceFile) map[string][]SourceFile {
	m := map[string][]SourceFile{}
	for _, f := range files {
		dir := filepath.Dir(f.Path)
		m[dir] = append(m[dir], f)
	}
	return m
}
