package polyglot

import (
	"strconv"
	"strings"
	"sync"

	py "github.com/tamnd/gopapy/parser"

	ir "github.com/aditya-c7/scanbase/internal/taintir"
)

type pyLower struct{ depth int }

// pyParseMu serialises parse and lowering. gopapy returns the parser, and the
// arena its AST points into, to a sync.Pool before ParseFile returns, so another
// parse would overwrite a tree that is still being read. Everything the lowering
// keeps is copied into IR nodes before the lock is released.
var pyParseMu sync.Mutex

// parsePython lowers a Python module. ok is false when gopapy rejects it.
func parsePython(src []byte) (root *ir.Node, ok bool) {
	if len(src) > maxASTBytes {
		return nil, false
	}
	defer func() {
		if recover() != nil {
			root, ok = nil, false
		}
	}()
	pyParseMu.Lock()
	defer pyParseMu.Unlock()
	m, err := py.ParseString("module.py", string(src))
	if err != nil || m == nil {
		return nil, false
	}
	l := &pyLower{}
	return ir.N(ir.KBlock, 1, 1, l.stmts(m.Body)...), true
}

func at(k ir.Kind, p py.Pos, kids ...*ir.Node) *ir.Node { return ir.N(k, p.Line, p.Col+1, kids...) }

func named(k ir.Kind, p py.Pos, name string, kids ...*ir.Node) *ir.Node {
	n := at(k, p, kids...)
	n.Name = name
	return n
}

func (l *pyLower) stmts(in []py.Stmt) []*ir.Node {
	out := make([]*ir.Node, 0, len(in))
	for _, s := range in {
		if n := l.stmt(s); n != nil {
			out = append(out, n)
		}
	}
	return out
}

func (l *pyLower) block(p py.Pos, in []py.Stmt) *ir.Node { return at(ir.KBlock, p, l.stmts(in)...) }

func (l *pyLower) exprs(in []py.Expr) []*ir.Node {
	out := make([]*ir.Node, 0, len(in))
	for _, x := range in {
		if n := l.expr(x); n != nil {
			out = append(out, n)
		}
	}
	return out
}

func (l *pyLower) stmt(s py.Stmt) *ir.Node {
	switch x := s.(type) {
	case *py.ExprStmt:
		return l.expr(x.Value)
	case *py.Assign:
		b := at(ir.KBlock, x.P)
		v := l.expr(x.Value)
		for _, t := range x.Targets {
			b.Kids = append(b.Kids, at(ir.KAssign, x.P, l.expr(t), v))
		}
		return b
	case *py.AnnAssign:
		if x.Value == nil {
			return nil
		}
		return at(ir.KAssign, x.P, l.expr(x.Target), l.expr(x.Value))
	case *py.AugAssign:
		n := at(ir.KAssign, x.P, l.expr(x.Target), l.expr(x.Value))
		if x.Op == "Add" || x.Op == "+" || x.Op == "+=" {
			n.Name = "+="
		}
		return n
	case *py.Return:
		return at(ir.KReturn, x.P, l.expr(x.Value))
	case *py.Raise:
		return named(ir.KReturn, x.P, "throw", l.expr(x.Exc))
	case *py.Break:
		return named(ir.KReturn, x.P, "throw")
	case *py.Continue:
		return named(ir.KReturn, x.P, "throw")
	case *py.Import:
		b := at(ir.KBlock, x.P)
		for _, a := range x.Names {
			local, path := a.Asname, a.Name
			if local == "" {
				local, _, _ = strings.Cut(a.Name, ".")
				path = local
			}
			b.Kids = append(b.Kids, at(ir.KAssign, x.P, named(ir.KIdent, x.P, local), named(ir.KImport, x.P, path)))
		}
		return b
	case *py.ImportFrom:
		b := at(ir.KBlock, x.P)
		for _, a := range x.Names {
			local := a.Asname
			if local == "" {
				local = a.Name
			}
			path := a.Name
			if x.Module != "" {
				path = x.Module + "." + a.Name
			}
			b.Kids = append(b.Kids, at(ir.KAssign, x.P, named(ir.KIdent, x.P, local), named(ir.KImport, x.P, path)))
		}
		return b
	case *py.If:
		return at(ir.KIf, x.P, l.expr(x.Test), l.block(x.P, x.Body), l.block(x.P, x.Orelse))
	case *py.While:
		return at(ir.KLoop, x.P, nil, l.expr(x.Test), l.block(x.P, x.Body), l.block(x.P, x.Orelse))
	case *py.For:
		return at(ir.KLoop, x.P, l.expr(x.Target), l.expr(x.Iter), l.block(x.P, x.Body), l.block(x.P, x.Orelse))
	case *py.AsyncFor:
		return at(ir.KLoop, x.P, l.expr(x.Target), l.expr(x.Iter), l.block(x.P, x.Body))
	case *py.Try:
		b := l.block(x.P, x.Body)
		for _, h := range x.Handlers {
			b.Kids = append(b.Kids, at(ir.KIf, h.P, nil, l.block(h.P, h.Body)))
		}
		b.Kids = append(b.Kids, l.stmts(x.Orelse)...)
		b.Kids = append(b.Kids, l.stmts(x.Finalbody)...)
		return b
	case *py.TryStar:
		return l.block(x.P, x.Body)
	case *py.With:
		return l.with(x.P, x.Items, x.Body)
	case *py.AsyncWith:
		return l.with(x.P, x.Items, x.Body)
	case *py.FunctionDef:
		return l.fn(x.P, x.Name, x.Args, x.Body, x.DecoratorList)
	case *py.AsyncFunctionDef:
		return l.fn(x.P, x.Name, x.Args, x.Body, x.DecoratorList)
	case *py.ClassDef:
		return l.block(x.P, x.Body)
	case *py.Match:
		b := at(ir.KBlock, x.P, l.expr(x.Subject))
		for _, c := range x.Cases {
			b.Kids = append(b.Kids, at(ir.KIf, c.P, nil, l.block(c.P, c.Body)))
		}
		return b
	}
	return nil
}

func (l *pyLower) with(p py.Pos, items []*py.WithItem, body []py.Stmt) *ir.Node {
	b := at(ir.KBlock, p)
	for _, it := range items {
		if it.OptionalVars != nil {
			b.Kids = append(b.Kids, at(ir.KAssign, p, l.expr(it.OptionalVars), l.expr(it.ContextExpr)))
		} else {
			b.Kids = append(b.Kids, l.expr(it.ContextExpr))
		}
	}
	b.Kids = append(b.Kids, l.stmts(body)...)
	return b
}

var routeVerbs = map[string]bool{"route": true, "get": true, "post": true, "put": true, "delete": true, "patch": true, "websocket": true, "api_route": true}

func lastName(x py.Expr) string {
	switch v := x.(type) {
	case *py.Name:
		return v.Id
	case *py.Attribute:
		return v.Attr
	case *py.Call:
		return lastName(v.Func)
	case *py.Subscript:
		return lastName(v.Value)
	}
	return ""
}

var injectedTypes = map[string]bool{"Request": true, "Response": true, "Session": true, "AsyncSession": true, "BackgroundTasks": true, "WebSocket": true, "int": true, "float": true, "bool": true, "UUID": true}

func (l *pyLower) fn(p py.Pos, name string, args *py.Arguments, body []py.Stmt, decorators []py.Expr) *ir.Node {
	n := named(ir.KFunc, p, name)
	route := false
	for _, d := range decorators {
		if c, ok := d.(*py.Call); ok {
			if a, ok := c.Func.(*py.Attribute); ok && routeVerbs[a.Attr] {
				route = true
			}
		}
	}
	add := func(a *py.Arg, def py.Expr) {
		if a == nil {
			return
		}
		param := named(ir.KIdent, a.P, a.Name)
		marker := lastName(def)
		switch {
		case marker == "Depends" || marker == "Security" || injectedTypes[lastName(a.Annotation)]:
		case marker == "Query" || marker == "Path" || marker == "Body" || marker == "Form" || marker == "Header" || marker == "Cookie" || marker == "File":
			param.Text = "remote"
		case route && a.Name != "self" && a.Name != "request":
			param.Text = "remote"
		}
		n.Params = append(n.Params, param)
	}
	if args != nil {
		positional := append(append([]*py.Arg{}, args.PosOnly...), args.Args...)
		offset := len(positional) - len(args.Defaults)
		for i, a := range positional {
			var def py.Expr
			if i >= offset && i-offset < len(args.Defaults) {
				def = args.Defaults[i-offset]
			}
			add(a, def)
		}
		for i, a := range args.KwOnly {
			var def py.Expr
			if i < len(args.KwOnlyDef) {
				def = args.KwOnlyDef[i]
			}
			add(a, def)
		}
		add(args.Vararg, nil)
		add(args.Kwarg, nil)
	}
	n.Kids = []*ir.Node{l.block(p, body)}
	return n
}

func (l *pyLower) comp(p py.Pos, elt py.Expr, gens []*py.Comprehension) *ir.Node {
	b := at(ir.KBlock, p)
	for _, g := range gens {
		b.Kids = append(b.Kids, at(ir.KAssign, p, l.expr(g.Target), l.expr(g.Iter)))
	}
	return at(ir.KUnion, p, b, l.expr(elt))
}

func (l *pyLower) expr(x py.Expr) *ir.Node {
	if x == nil || l.depth > 400 {
		return nil
	}
	l.depth++
	defer func() { l.depth-- }()
	switch v := x.(type) {
	case *py.Constant:
		if s, ok := v.Value.(string); ok && v.Kind == "str" {
			n := at(ir.KString, v.P)
			n.Text = s
			return n
		}
		n := at(ir.KLit, v.P)
		n.Text = v.Kind
		if i, ok := v.Value.(int64); ok {
			n.Text = strconv.FormatInt(i, 10)
		}
		if _, ok := v.Value.([]byte); ok {
			n.Text = "bytes"
		}
		return n
	case *py.Name:
		return named(ir.KIdent, v.P, v.Id)
	case *py.Attribute:
		return named(ir.KMember, v.P, v.Attr, l.expr(v.Value))
	case *py.Subscript:
		obj := l.expr(v.Value)
		if c, ok := v.Slice.(*py.Constant); ok && c.Kind == "str" {
			if s, ok := c.Value.(string); ok {
				return named(ir.KMember, v.P, s, obj)
			}
		}
		return at(ir.KIndex, v.P, obj, l.expr(v.Slice))
	case *py.Call:
		n := at(ir.KCall, v.P, l.expr(v.Func))
		n.Kids = append(n.Kids, l.exprs(v.Args)...)
		for _, k := range v.Keywords {
			if k.Arg == "" {
				n.Kids = append(n.Kids, l.expr(k.Value))
				continue
			}
			n.Kids = append(n.Kids, named(ir.KPair, k.P, k.Arg, l.expr(k.Value)))
		}
		return n
	case *py.BinOp:
		switch v.Op {
		case "Add", "+", "Mod", "%":
			return at(ir.KConcat, v.P, l.expr(v.Left), l.expr(v.Right))
		}
		return at(ir.KUnion, v.P, l.expr(v.Left), l.expr(v.Right))
	case *py.BoolOp:
		return at(ir.KUnion, v.P, l.exprs(v.Values)...)
	case *py.UnaryOp:
		if v.Op == "Not" || v.Op == "not" {
			return at(ir.KNot, v.P, l.expr(v.Operand))
		}
		return l.expr(v.Operand)
	case *py.Compare:
		if len(v.Ops) == 1 && len(v.Comparators) == 1 {
			op := map[string]string{"In": "in", "NotIn": "not in", "Eq": "==", "NotEq": "!=", "in": "in", "not in": "not in", "==": "==", "!=": "!="}[v.Ops[0]]
			return named(ir.KCompare, v.P, op, l.expr(v.Left), l.expr(v.Comparators[0]))
		}
		return at(ir.KOther, v.P, append([]*ir.Node{l.expr(v.Left)}, l.exprs(v.Comparators)...)...)
	case *py.JoinedStr:
		if len(v.Values) == 0 {
			return at(ir.KString, v.P)
		}
		return at(ir.KConcat, v.P, l.exprs(v.Values)...)
	case *py.FormattedValue:
		return l.expr(v.Value)
	case *py.List:
		return at(ir.KArray, v.P, l.exprs(v.Elts)...)
	case *py.Tuple:
		return at(ir.KArray, v.P, l.exprs(v.Elts)...)
	case *py.Set:
		return at(ir.KArray, v.P, l.exprs(v.Elts)...)
	case *py.Dict:
		n := at(ir.KObject, v.P)
		for i, val := range v.Values {
			key := strconv.Itoa(i)
			if i < len(v.Keys) {
				if c, ok := v.Keys[i].(*py.Constant); ok {
					if s, ok := c.Value.(string); ok {
						key = s
					}
				}
			}
			n.Kids = append(n.Kids, named(ir.KPair, v.P, key, l.expr(val)))
		}
		return n
	case *py.ListComp:
		return l.comp(v.P, v.Elt, v.Gens)
	case *py.SetComp:
		return l.comp(v.P, v.Elt, v.Gens)
	case *py.GeneratorExp:
		return l.comp(v.P, v.Elt, v.Gens)
	case *py.DictComp:
		return l.comp(v.P, v.Value, v.Gens)
	case *py.Lambda:
		n := l.fn(v.P, "", v.Args, nil, nil)
		n.Kids = []*ir.Node{l.expr(v.Body)}
		return n
	case *py.NamedExpr:
		return at(ir.KBlock, v.P, at(ir.KAssign, v.P, l.expr(v.Target), l.expr(v.Value)))
	case *py.Starred:
		return l.expr(v.Value)
	case *py.Await:
		return l.expr(v.Value)
	case *py.Yield:
		return l.expr(v.Value)
	case *py.YieldFrom:
		return l.expr(v.Value)
	case *py.IfExp:
		return at(ir.KUnion, v.P, at(ir.KBlock, v.P, l.expr(v.Test)), l.expr(v.Body), l.expr(v.OrElse))
	}
	return nil
}
