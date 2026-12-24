package taintir

import (
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

const (
	maxDepth = 4
	maxSteps = 400000
	maxTrace = 12
)

// Model supplies language and framework knowledge.
type Model interface {
	// Source reports whether reading a dotted path yields untrusted data.
	Source(path string) (Trust, string, bool)
	// Call models a call. It returns false when the callee is not modeled.
	Call(e *Engine, c *Call) (Val, bool)
	// Assign observes every assignment (property sinks such as innerHTML).
	Assign(e *Engine, target *Node, path string, v Val)
}

// Call is an evaluated call site.
type Call struct {
	Node   *Node
	Name   string // canonical callee path, for example child_process.exec
	Method string // last segment
	Recv   Val
	Args   []Val
	Nodes  []*Node // argument nodes
	Kw     map[string]Val
	Tagged bool
	New    bool
}

// Arg returns argument i, or a constant when absent.
func (c *Call) Arg(i int) Val {
	if i < len(c.Args) {
		return c.Args[i]
	}
	return Val{Const: true, Safe: SanAll}
}

type hit struct {
	f     finding.Finding
	trust Trust
}

// Engine runs the analysis over one file.
type Engine struct {
	Path    string
	Lines   []string
	ParseOK bool

	model  Model
	found  map[string]hit
	called map[string]bool
	funcs  []pending
	done   map[*Node]bool
	depth  int
	steps  int
	rets   []Val
	active map[*Node]bool
	marks  map[string]bool // facts that hold on the current path, such as a response type
}

type pending struct {
	fn *Node
	sc *scope
}

// Run analyzes a lowered module and returns deterministic findings.
func Run(path string, lines []string, root *Node, m Model, parseOK bool) []finding.Finding {
	e := &Engine{Path: path, Lines: lines, ParseOK: parseOK, model: m,
		found: map[string]hit{}, called: map[string]bool{}, done: map[*Node]bool{}, active: map[*Node]bool{}}
	e.collectCalled(root)
	e.exec(root, newScope(nil))
	// Functions nobody calls in this file are analyzed with unknown parameters.
	for i := 0; i < len(e.funcs); i++ {
		p := e.funcs[i]
		if !e.done[p.fn] {
			e.invoke(p.fn, p.sc, nil, e.defaultParam(p.fn))
		}
	}
	return e.results()
}

// Mark records a fact about the current path. It is dropped when the enclosing
// branch or function ends.
func (e *Engine) Mark(k string) {
	if e.marks == nil {
		e.marks = map[string]bool{}
	}
	e.marks[k] = true
}

// Marked reports whether k was recorded on the current path.
func (e *Engine) Marked(k string) bool { return e.marks[k] }

func (e *Engine) saveMarks() func() {
	old := e.marks
	e.marks = map[string]bool{}
	for k := range old {
		e.marks[k] = true
	}
	return func() { e.marks = old }
}

func (e *Engine) collectCalled(n *Node) {
	if n == nil {
		return
	}
	if n.Kind == KCall {
		if c := n.Kid(0); c != nil && (c.Kind == KIdent || c.Kind == KMember) {
			e.called[c.Name] = true
		}
	}
	for _, k := range n.Kids {
		e.collectCalled(k)
	}
}

func (e *Engine) defaultParam(fn *Node) Val {
	if e.called[fn.Name] {
		return Val{}
	}
	return Val{Trust: TrustUnknown}
}

func (e *Engine) snippet(line int) string {
	if line < 1 || line > len(e.Lines) {
		return ""
	}
	s := strings.TrimSpace(e.Lines[line-1])
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func (e *Engine) step(n *Node, k finding.TraceKind, msg string) finding.TraceStep {
	return finding.TraceStep{File: e.Path, Line: n.Line, Column: n.Col, Kind: k, Code: e.snippet(n.Line), Message: msg}
}

// Source returns a fresh tainted value that originates at n.
func (e *Engine) Source(t Trust, label string, n *Node) Val {
	return Val{Trust: t, Trace: []finding.TraceStep{e.step(n, finding.TraceSource, label)}}
}

func (e *Engine) hop(v Val, n *Node, msg string) Val {
	if v.Trust == TrustNone || len(v.Trace) == 0 || len(v.Trace) >= maxTrace {
		return v
	}
	if last := v.Trace[len(v.Trace)-1]; last.Line == n.Line {
		return v
	}
	v.Trace = append(append([]finding.TraceStep{}, v.Trace...), e.step(n, finding.TracePropagation, msg))
	return v
}

// invoke evaluates fn with the given arguments and returns its result.
func (e *Engine) invoke(fn *Node, sc *scope, args []Val, def Val) Val {
	if e.active[fn] || e.depth >= maxDepth || e.steps > maxSteps {
		return Val{}
	}
	e.done[fn] = true
	e.active[fn] = true
	defer delete(e.active, fn)
	inner := newScope(sc)
	for i, p := range fn.Params {
		v := def
		if i < len(args) {
			v = args[i]
		}
		if p.Text == "remote" && v.Trust < TrustRemote {
			v = e.Source(TrustRemote, "request parameter "+p.Name, p)
		}
		if p.Name == "self" || p.Name == "this" || p.Name == "cls" {
			v = Val{}
		}
		e.bind(p, v, inner)
	}
	if args != nil {
		e.depth++
		defer func() { e.depth-- }()
	}
	defer e.saveMarks()()
	saved := e.rets
	e.rets = nil
	body := fn.Kid(0)
	if body != nil && body.Kind != KBlock {
		e.rets = append(e.rets, e.eval(body, inner))
	} else {
		e.exec(body, inner)
	}
	var out Val
	for i, r := range e.rets {
		if i == 0 {
			out = r
		} else {
			out = Join(out, r)
		}
	}
	e.rets = saved
	return out
}

func (e *Engine) bind(target *Node, v Val, sc *scope) {
	if target == nil {
		return
	}
	switch target.Kind {
	case KIdent:
		sc.vars[target.Name] = v
	case KPattern:
		for _, p := range target.Kids {
			if p.Kind != KPair {
				e.bind(p, v, sc)
				continue
			}
			item := e.member(v, p.Name, p)
			e.bind(p.Kid(0), item, sc)
		}
	case KList:
		for _, t := range target.Kids {
			e.bind(t, v, sc)
		}
	}
	for _, p := range target.Params {
		e.bind(p, v, sc)
	}
}

// member derives the value of v.name.
func (e *Engine) member(v Val, name string, at *Node) Val {
	out := Val{Trust: v.Trust, Safe: v.Safe, Trace: v.Trace}
	if f, ok := v.Fields[name]; ok {
		out = f
	}
	if v.Type != "" {
		out.Type = v.Type + "." + name
		if t, label, ok := e.model.Source(out.Type); ok && t > out.Trust {
			s := e.Source(t, label, at)
			s.Type = out.Type
			return s
		}
	}
	return out
}

func (e *Engine) exec(n *Node, sc *scope) {
	if n == nil || e.steps > maxSteps {
		return
	}
	e.steps++
	switch n.Kind {
	case KBlock:
		for _, k := range n.Kids {
			e.exec(k, sc)
		}
	case KFunc:
		v := Val{Fn: n, scope: sc, Const: true, Safe: SanAll}
		if n.Name != "" {
			sc.vars[n.Name] = v
		}
		e.funcs = append(e.funcs, pending{n, sc})
	case KAssign:
		e.assign(n, sc)
	case KReturn:
		var v Val
		if k := n.Kid(0); k != nil {
			v = e.eval(k, sc)
		}
		if n.Name != "throw" {
			e.rets = append(e.rets, v)
		}
	case KIf:
		e.ifStmt(n, sc)
	case KLoop:
		before := sc.snapshot()
		var it Val
		if x := n.Kid(1); x != nil {
			it = e.eval(x, sc)
		}
		e.bind(n.Kid(0), it, sc)
		for pass := 0; pass < 2; pass++ {
			for _, k := range n.Kids[min(2, len(n.Kids)):] {
				e.exec(k, sc)
			}
		}
		merge(sc, before)
	default:
		e.eval(n, sc)
	}
}

func merge(sc *scope, other map[string]Val) {
	for k, v := range other {
		if cur, ok := sc.vars[k]; ok {
			sc.vars[k] = Join(cur, v)
		} else {
			sc.vars[k] = v
		}
	}
}

func terminates(n *Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case KReturn:
		return true
	case KBlock, KOther, KUnion:
		for _, k := range n.Kids {
			if terminates(k) {
				return true
			}
		}
	case KCall:
		c := n.Kid(0)
		return c != nil && (c.Name == "abort" || c.Name == "exit")
	}
	return false
}

type guard struct {
	name string
	san  San
	pos  bool // true when the condition holding means the value is safe
}

// guards finds validations inside a condition.
func (e *Engine) guards(c *Node, pos bool, sc *scope, out *[]guard) {
	if c == nil {
		return
	}
	switch c.Kind {
	case KNot:
		e.guards(c.Kid(0), !pos, sc, out)
	case KUnion, KOther:
		for _, k := range c.Kids {
			e.guards(k, pos, sc, out)
		}
	case KCompare:
		id := rootName(c.Kid(0))
		if id == "" {
			return
		}
		switch c.Name {
		case "in":
			*out = append(*out, guard{id, SanAll, pos})
		case "not in":
			*out = append(*out, guard{id, SanAll, !pos})
		case "==", "!=":
			if r := c.Kid(1); r != nil && r.Kind == KString {
				*out = append(*out, guard{id, SanAll, pos == (c.Name == "==")})
			}
		}
	case KCall:
		callee := c.Kid(0)
		if callee == nil || callee.Kind != KMember {
			return
		}
		recv := rootName(callee.Kid(0))
		arg := rootName(c.Kid(1))
		switch callee.Name {
		case "has", "includes", "indexOf":
			// allow.includes(x): x is in a known set
			if arg != "" && recv != "" && !e.isTainted(recv, sc) {
				*out = append(*out, guard{arg, SanAll, pos})
			}
		case "test":
			// /^[a-z]+$/.test(x) allowlists x when the pattern is fully anchored
			// and the flags cannot widen the match.
			if recv != "" {
				return
			}
			lit := ""
			if callee.Kid(0) != nil {
				lit = callee.Kid(0).Text
			}
			argName := rootName(c.Kid(1))
			if argName == "" {
				return
			}
			shell, pathOK := regexGuard(lit)
			san := San(0)
			if shell {
				san |= SanShell
			}
			if pathOK {
				san |= SanPath
			}
			if san != 0 {
				*out = append(*out, guard{argName, san, pos})
			}
			return
		case "startsWith", "startswith":
			if recv == "" {
				return
			}
			san := San(0)
			if a := c.Kid(1); a != nil && a.Kind == KString {
				if FixedHostPrefix(a.Text) {
					san |= SanSSRF | SanRedirect
				}
				if a.Text == "/" {
					san = SanRedirect
				}
				if pathPrefixSafe(a.Text) {
					san |= SanPath
				}
			} else if a := c.Kid(1); a != nil && pathPrefixNode(a) {
				san |= SanPath
			}
			if san&SanPath == 0 {
				e.Mark("weak-path:" + recv)
			}
			*out = append(*out, guard{recv, san, pos})
		case "isdigit", "isalnum", "isnumeric":
			if recv != "" {
				*out = append(*out, guard{recv, SanAll, pos})
			}
		case "is_relative_to":
			if recv != "" {
				*out = append(*out, guard{recv, SanPath, pos})
			}
		}
	}
}

func pathPrefixSafe(s string) bool {
	return strings.HasSuffix(s, "/") || strings.HasSuffix(s, "\\")
}

func pathPrefixNode(n *Node) bool {
	if n == nil {
		return false
	}
	if n.Kind == KString {
		return pathPrefixSafe(n.Text)
	}
	if n.Kind == KConcat || n.Kind == KOther {
		for _, k := range n.Kids {
			if k != nil && (k.Kind == KString && pathPrefixSafe(k.Text) || strings.Contains(k.Name, "sep") || k.Name == "sep") {
				return true
			}
		}
	}
	if n.Kind == KMember && (n.Name == "sep" || strings.HasSuffix(n.Name, "sep")) {
		return true
	}
	return false
}

func (e *Engine) isTainted(name string, sc *scope) bool {
	v, ok := sc.lookup(name)
	return ok && v.Trust == TrustRemote
}

func rootName(n *Node) string {
	for n != nil {
		switch n.Kind {
		case KIdent:
			return n.Name
		case KMember, KIndex:
			n = n.Kid(0)
		case KCall:
			n = n.Kid(0)
		default:
			return ""
		}
	}
	return ""
}

func apply(sc *scope, gs []guard, pos bool) {
	for _, g := range gs {
		if g.pos != pos {
			continue
		}
		if v, ok := sc.lookup(g.name); ok {
			v.Safe |= g.san
			sc.vars[g.name] = v
		}
	}
}

func (e *Engine) ifStmt(n *Node, sc *scope) {
	cond, then, els := n.Kid(0), n.Kid(1), n.Kid(2)
	e.eval(cond, sc)
	var gs []guard
	e.guards(cond, true, sc, &gs)
	before := sc.snapshot()
	apply(sc, gs, true)
	restore := e.saveMarks()
	e.exec(then, sc)
	restore()
	thenState := sc.vars
	sc.vars = before
	before = sc.snapshot()
	apply(sc, gs, false)
	restore = e.saveMarks()
	e.exec(els, sc)
	restore()
	switch {
	case terminates(then):
		// only the false path continues
	case terminates(els):
		sc.vars = thenState
	default:
		// join both outcomes, starting from the state without guard bits
		elseState := sc.vars
		sc.vars = thenState
		merge(sc, elseState)
	}
}

func (e *Engine) assign(n *Node, sc *scope) {
	target, value := n.Kid(0), n.Kid(1)
	if target == nil {
		return
	}
	v := e.eval(value, sc)
	if value != nil && value.Kind == KFunc && target.Kind == KIdent {
		v.Fn, v.scope = value, sc
	}
	if n.Name == "+=" {
		old := e.eval(target, sc)
		v = concat(old, v)
	}
	switch target.Kind {
	case KIdent:
		v = e.hop(v, n, "assigned to "+target.Name)
		e.model.Assign(e, target, target.Name, v)
		for c := sc; c != nil; c = c.parent {
			if _, ok := c.vars[target.Name]; ok && n.Name == "+=" {
				c.vars[target.Name] = v
				return
			}
		}
		sc.vars[target.Name] = v
	case KMember, KIndex:
		base := e.eval(target.Kid(0), sc)
		path := e.path(target, sc)
		e.model.Assign(e, target, path, v)
		if id := rootName(target); id != "" && v.Trust > TrustNone && v.Trust > base.Trust {
			if cur, ok := sc.lookup(id); ok {
				sc.vars[id] = Join(cur, v)
			}
		}
	default:
		e.bind(target, v, sc)
	}
}

func (e *Engine) path(n *Node, sc *scope) string {
	if n == nil {
		return ""
	}
	switch n.Kind {
	case KIdent:
		if v, ok := sc.lookup(n.Name); ok && v.Type != "" {
			return v.Type
		}
		return n.Name
	case KMember:
		return e.path(n.Kid(0), sc) + "." + n.Name
	case KIndex:
		return e.path(n.Kid(0), sc)
	case KCall:
		return e.path(n.Kid(0), sc) + "()"
	case KImport:
		return n.Name
	}
	return ""
}

func concat(a, b Val) Val {
	out := Val{Built: true, Const: a.Const && b.Const, Str: a.Str + b.Str, Prefix: a.Prefix}
	if a.Const {
		out.Prefix = a.Str + b.Prefix
	}
	switch {
	case a.Trust == TrustNone:
		out.Trust, out.Trace, out.Safe = b.Trust, b.Trace, b.Safe
	case b.Trust == TrustNone:
		out.Trust, out.Trace, out.Safe = a.Trust, a.Trace, a.Safe
	default:
		out.Safe = a.Safe & b.Safe
		out.Trust, out.Trace = a.Trust, a.Trace
		if b.Trust > a.Trust {
			out.Trust, out.Trace = b.Trust, b.Trace
		}
	}
	return out
}

func (e *Engine) eval(n *Node, sc *scope) Val {
	if n == nil {
		return Val{Const: true, Safe: SanAll}
	}
	e.steps++
	if e.steps > maxSteps {
		return Val{}
	}
	switch n.Kind {
	case KString:
		return constVal(n.Text)
	case KLit:
		return Val{Const: true, Safe: SanAll, Str: n.Text}
	case KImport:
		return Val{Type: n.Name, Const: true, Safe: SanAll}
	case KIdent:
		if v, ok := sc.lookup(n.Name); ok {
			return v
		}
		if t, label, ok := e.model.Source(n.Name); ok {
			if t == TrustNone { // well known global
				return Val{Type: n.Name}
			}
			s := e.Source(t, label, n)
			s.Type = n.Name
			return s
		}
		if n.Name == strings.ToUpper(n.Name) {
			return Val{Type: n.Name} // UPPER_CASE names are constants by convention
		}
		return Val{Type: n.Name, Trust: TrustUnknown}
	case KMember:
		base := e.eval(n.Kid(0), sc)
		out := e.member(base, n.Name, n)
		if p := e.path(n, sc); out.Trust < TrustRemote && p != "" {
			if t, label, ok := e.model.Source(p); ok && t > TrustNone && (t > out.Trust || out.Trust == TrustUnknown) {
				s := e.Source(t, label, n)
				s.Type = p
				return s
			}
		}
		if out.Type == "" {
			out.Type = e.path(n, sc)
		}
		return out
	case KIndex:
		base := e.eval(n.Kid(0), sc)
		idx := e.eval(n.Kid(1), sc)
		if base.Fields != nil {
			// lookup in a literal table: the result is one of its values
			if f, ok := base.Fields[idx.Str]; ok && idx.Const {
				return f
			}
			var out Val
			first := true
			for _, f := range base.Fields {
				if first {
					out, first = f, false
				} else if f.Trust > out.Trust {
					out = f
				} else {
					out.Const = out.Const && f.Const
				}
			}
			return out
		}
		base.Const = base.Const && idx.Const
		return e.hop(base, n, "indexed")
	case KConcat:
		var out Val
		for i, k := range n.Kids {
			v := e.eval(k, sc)
			if i == 0 {
				out = v
				out.Built = true
				out.Type, out.Fields = "", nil
			} else {
				out = concat(out, v)
			}
		}
		return e.hop(out, n, "string built here")
	case KUnion, KArray:
		out := Val{Const: true, Safe: SanAll}
		first := true
		for _, k := range n.Kids {
			if k == nil {
				continue
			}
			if k.Kind == KBlock { // evaluated for effect only, such as a ternary test
				e.exec(k, sc)
				continue
			}
			v := e.eval(k, sc)
			if first {
				out, first = v, false
			} else {
				out = Join(out, v)
			}
		}
		return out
	case KObject:
		out := Val{Const: true, Safe: SanAll, Fields: map[string]Val{}}
		for _, k := range n.Kids {
			var v Val
			if k.Kind == KPair {
				v = e.eval(k.Kid(0), sc)
				out.Fields[k.Name] = v
			} else {
				v = e.eval(k, sc)
			}
			out.Const = out.Const && v.Const
			if v.Trust > out.Trust {
				out.Trust, out.Trace, out.Safe = v.Trust, v.Trace, v.Safe
			}
		}
		return out
	case KCall:
		return e.call(n, sc)
	case KFunc:
		// anonymous functions (handlers, callbacks) are analyzed where defined
		if !e.done[n] {
			e.invoke(n, sc, nil, Val{Trust: TrustUnknown})
		}
		return Val{Fn: n, scope: sc, Const: true, Safe: SanAll}
	case KBlock, KAssign, KIf, KLoop, KReturn:
		e.exec(n, sc)
		return Val{}
	default:
		for _, k := range n.Kids {
			e.eval(k, sc)
		}
		return Val{Safe: SanAll}
	}
}

func (e *Engine) call(n *Node, sc *scope) Val {
	callee := n.Kid(0)
	c := &Call{Node: n, Kw: map[string]Val{}, Tagged: n.Name == "tagged", New: n.Name == "new"}
	var fnv Val
	if callee != nil {
		if callee.Kind == KMember {
			c.Recv = e.eval(callee.Kid(0), sc)
			c.Method = callee.Name
			fnv = e.member(c.Recv, callee.Name, callee)
		} else {
			fnv = e.eval(callee, sc)
			c.Method = callee.Name
		}
	}
	c.Name = fnv.Type
	if c.Name == "" {
		c.Name = e.path(callee, sc)
	}
	if i := strings.LastIndexByte(c.Name, '.'); c.Method == "" && i >= 0 {
		c.Method = c.Name[i+1:]
	}
	var callbacks []*Node
	for _, a := range n.Kids[min(1, len(n.Kids)):] {
		if a.Kind == KFunc {
			callbacks = append(callbacks, a)
			c.Args = append(c.Args, Val{Fn: a, scope: sc, Const: true, Safe: SanAll})
			c.Nodes = append(c.Nodes, a)
			continue
		}
		if a.Kind == KPair {
			c.Kw[a.Name] = e.eval(a.Kid(0), sc)
			continue
		}
		c.Args = append(c.Args, e.eval(a, sc))
		c.Nodes = append(c.Nodes, a)
	}
	// callbacks see the data of the value they are chained on (then, map, forEach)
	var mapped *Val
	for _, cb := range callbacks {
		if !e.done[cb] {
			def := Val{Trust: c.Recv.Trust, Trace: c.Recv.Trace, Safe: c.Recv.Safe}
			if def.Trust == TrustNone {
				def = Val{}
			}
			r := e.invoke(cb, sc, nil, def)
			if c.Method == "map" || c.Method == "flatMap" {
				mapped = &r // the result holds what the callback returns
			}
		}
	}
	if callee != nil && callee.Kind == KFunc {
		e.eval(callee, sc)
	}
	if v, ok := e.model.Call(e, c); ok {
		if v.Trust > TrustNone {
			v = e.hop(v, n, "through "+c.Name)
		}
		return v
	}
	if mapped != nil {
		mapped.Type, mapped.Fields = "", nil
		return *mapped
	}
	// local function: evaluate it with these arguments
	if fnv.Fn != nil {
		return e.hop(e.invoke(fnv.Fn, fnv.scope, c.Args, Val{Const: true, Safe: SanAll}), n, "returned from "+c.Name)
	}
	// method on tainted data (trim, split, get, toString) keeps the taint
	if callee != nil && callee.Kind == KMember && c.Recv.Trust > TrustNone {
		v := Val{Trust: c.Recv.Trust, Safe: c.Recv.Safe, Trace: c.Recv.Trace, Built: c.Recv.Built, Str: c.Recv.Str, Type: c.Name + "()"}
		return e.hop(v, n, c.Method+" on untrusted value")
	}
	return Val{Type: c.Name + "()"}
}
