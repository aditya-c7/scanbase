package polyglot

import (
	"strings"

	ts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/odvcencio/gotreesitter/grammars/tsx"
	"github.com/odvcencio/gotreesitter/grammars/typescript"

	ir "github.com/aditya-c7/scanbase/internal/taintir"
)

// maxASTBytes bounds AST parsing; larger or minified files use the lexer rules.
const maxASTBytes = 600 << 10

type jsLower struct {
	src    []byte
	lang   *ts.Language
	depth  int
	server bool // module starts with 'use server'
}

// parseJS lowers a JavaScript or TypeScript file. ok is false when the file
// cannot be parsed, so the caller can fall back to lexer rules.
func parseJS(ext string, src []byte) (root *ir.Node, clean, ok bool) {
	if len(src) > maxASTBytes {
		return nil, false, false
	}
	defer func() {
		if recover() != nil {
			root, ok = nil, false
		}
	}()
	var lang *ts.Language
	switch ext {
	case ".ts", ".mts", ".cts":
		lang = typescript.Language()
	case ".tsx":
		lang = tsx.Language()
	default:
		lang = javascript.Language()
	}
	p := ts.NewParser(lang)
	p.SetTimeoutMicros(3_000_000)
	tree, err := p.Parse(src)
	if err != nil || tree == nil {
		return nil, false, false
	}
	defer tree.Release()
	r := tree.RootNode()
	if r == nil || r.Type(lang) == "ERROR" {
		return nil, false, false
	}
	l := &jsLower{src: src, lang: lang}
	head := strings.TrimSpace(string(src[:min(len(src), 400)]))
	l.server = strings.HasPrefix(head, "'use server'") || strings.HasPrefix(head, `"use server"`)
	return l.lower(r), !r.HasError(), true
}

func (l *jsLower) typ(n *ts.Node) string { return n.Type(l.lang) }

func (l *jsLower) field(n *ts.Node, name string) *ts.Node { return n.ChildByFieldName(name, l.lang) }

func (l *jsLower) node(k ir.Kind, n *ts.Node, kids ...*ir.Node) *ir.Node {
	p := n.StartPoint()
	return ir.N(k, int(p.Row)+1, int(p.Column)+1, kids...)
}

func (l *jsLower) named(n *ts.Node) []*ts.Node {
	var out []*ts.Node
	for i := 0; i < n.NamedChildCount(); i++ {
		if c := n.NamedChild(i); c != nil && l.typ(c) != "comment" {
			out = append(out, c)
		}
	}
	return out
}

func (l *jsLower) all(n *ts.Node) []*ir.Node {
	var out []*ir.Node
	for _, c := range l.named(n) {
		if x := l.lower(c); x != nil {
			out = append(out, x)
		}
	}
	return out
}

func (l *jsLower) ident(n *ts.Node, name string) *ir.Node {
	x := l.node(ir.KIdent, n)
	x.Name = name
	return x
}

func unquote(s string) string {
	if len(s) >= 2 {
		return s[1 : len(s)-1]
	}
	return s
}

func moduleName(s string) string { return strings.TrimPrefix(unquote(s), "node:") }

func (l *jsLower) lower(n *ts.Node) *ir.Node {
	if n == nil {
		return nil
	}
	if l.depth > 400 {
		return nil
	}
	l.depth++
	defer func() { l.depth-- }()
	t := l.typ(n)
	switch t {
	case "comment", "interface_declaration", "type_alias_declaration", "type_annotation", "ambient_declaration":
		return nil
	case "program", "statement_block", "class_body", "switch_body", "switch_case", "switch_default", "try_statement", "catch_clause", "finally_clause", "else_clause":
		return l.node(ir.KBlock, n, l.all(n)...)
	case "identifier", "shorthand_property_identifier", "this", "undefined":
		if t == "undefined" {
			return l.node(ir.KLit, n)
		}
		return l.ident(n, n.Text(l.src))
	case "string":
		x := l.node(ir.KString, n)
		x.Text = unquote(n.Text(l.src))
		return x
	case "number", "true", "false", "null", "regex":
		x := l.node(ir.KLit, n)
		x.Text = n.Text(l.src)
		return x
	case "template_string":
		return l.template(n)
	case "member_expression":
		x := l.node(ir.KMember, n, l.lower(l.field(n, "object")))
		if p := l.field(n, "property"); p != nil {
			x.Name = p.Text(l.src)
		}
		return x
	case "subscript_expression":
		obj, idx := l.lower(l.field(n, "object")), l.lower(l.field(n, "index"))
		if idx != nil && idx.Kind == ir.KString {
			x := l.node(ir.KMember, n, obj)
			x.Name = idx.Text
			return x
		}
		return l.node(ir.KIndex, n, obj, idx)
	case "call_expression", "new_expression":
		return l.call(n)
	case "await_expression", "parenthesized_expression", "non_null_expression", "spread_element", "yield_expression":
		return l.node(ir.KUnion, n, l.all(n)...)
	case "as_expression", "satisfies_expression", "type_assertion", "instantiation_expression":
		kids := l.named(n)
		if len(kids) == 0 {
			return nil
		}
		if t == "type_assertion" {
			return l.lower(kids[len(kids)-1])
		}
		return l.lower(kids[0])
	case "ternary_expression":
		cond := l.lower(l.field(n, "condition"))
		x := l.node(ir.KUnion, n, l.lower(l.field(n, "consequence")), l.lower(l.field(n, "alternative")))
		return l.node(ir.KUnion, n, l.node(ir.KBlock, n, cond), x)
	case "binary_expression":
		op := ""
		if o := l.field(n, "operator"); o != nil {
			op = o.Text(l.src)
		}
		a, b := l.lower(l.field(n, "left")), l.lower(l.field(n, "right"))
		switch op {
		case "+":
			return l.node(ir.KConcat, n, a, b)
		case "||", "??":
			return l.node(ir.KUnion, n, a, b)
		case "&&":
			return l.node(ir.KOther, n, a, b)
		case "===", "==", "!==", "!=", "in":
			x := l.node(ir.KCompare, n, a, b)
			x.Name = map[string]string{"===": "==", "==": "==", "!==": "!=", "!=": "!=", "in": "in"}[op]
			return x
		}
		return l.node(ir.KOther, n, a, b)
	case "unary_expression":
		if o := l.field(n, "operator"); o != nil && o.Text(l.src) == "!" {
			return l.node(ir.KNot, n, l.lower(l.field(n, "argument")))
		}
		return l.node(ir.KOther, n, l.all(n)...)
	case "object":
		x := l.node(ir.KObject, n)
		for _, c := range l.named(n) {
			switch l.typ(c) {
			case "pair":
				p := l.node(ir.KPair, c, l.lower(l.field(c, "value")))
				if k := l.field(c, "key"); k != nil {
					p.Name = strings.Trim(k.Text(l.src), `"'`)
				}
				x.Kids = append(x.Kids, p)
			case "shorthand_property_identifier":
				p := l.node(ir.KPair, c, l.lower(c))
				p.Name = c.Text(l.src)
				x.Kids = append(x.Kids, p)
			default:
				if y := l.lower(c); y != nil {
					x.Kids = append(x.Kids, y)
				}
			}
		}
		return x
	case "array":
		return l.node(ir.KArray, n, l.all(n)...)
	case "lexical_declaration", "variable_declaration":
		return l.node(ir.KBlock, n, l.all(n)...)
	case "variable_declarator":
		target := l.pattern(l.field(n, "name"))
		val := l.field(n, "value")
		if val == nil {
			return nil
		}
		v := l.lower(val)
		if v != nil && v.Kind == ir.KFunc && target != nil && target.Kind == ir.KIdent {
			v.Name = target.Name
		}
		return l.node(ir.KAssign, n, target, v)
	case "assignment_expression", "augmented_assignment_expression":
		left := l.field(n, "left")
		var target *ir.Node
		if left != nil && (l.typ(left) == "object_pattern" || l.typ(left) == "array_pattern") {
			target = l.pattern(left)
		} else {
			target = l.lower(left)
		}
		x := l.node(ir.KAssign, n, target, l.lower(l.field(n, "right")))
		if t == "augmented_assignment_expression" {
			if o := l.field(n, "operator"); o != nil && o.Text(l.src) == "+=" {
				x.Name = "+="
			}
		}
		return x
	case "return_statement":
		return l.node(ir.KReturn, n, l.all(n)...)
	case "throw_statement":
		x := l.node(ir.KReturn, n, l.all(n)...)
		x.Name = "throw"
		return x
	case "break_statement", "continue_statement":
		x := l.node(ir.KReturn, n)
		x.Name = "throw"
		return x
	case "if_statement":
		alt := l.lower(l.field(n, "alternative"))
		return l.node(ir.KIf, n, l.lower(l.field(n, "condition")), l.lower(l.field(n, "consequence")), alt)
	case "for_in_statement":
		return l.node(ir.KLoop, n, l.pattern(l.field(n, "left")), l.lower(l.field(n, "right")), l.lower(l.field(n, "body")))
	case "for_statement", "while_statement", "do_statement":
		return l.node(ir.KLoop, n, nil, nil, l.node(ir.KBlock, n, l.all(n)...))
	case "function_declaration", "generator_function_declaration", "method_definition":
		name := ""
		if x := l.field(n, "name"); x != nil {
			name = x.Text(l.src)
		}
		return l.fn(n, name)
	case "arrow_function", "function_expression", "function", "generator_function":
		return l.fn(n, "")
	case "import_statement":
		return l.imports(n)
	case "export_statement":
		b := l.node(ir.KBlock, n, l.all(n)...)
		if l.server {
			markRemote(b)
		}
		return b
	case "jsx_attribute":
		return l.jsxAttr(n)
	}
	return l.node(ir.KOther, n, l.all(n)...)
}

// markRemote flags parameters of exported server actions as request data.
func markRemote(n *ir.Node) {
	for _, k := range n.Kids {
		if k == nil {
			continue
		}
		if k.Kind == ir.KFunc {
			for _, p := range k.Params {
				p.Text = "remote"
			}
			continue
		}
		if k.Kind == ir.KBlock || k.Kind == ir.KAssign {
			markRemote(k)
		}
	}
}

func (l *jsLower) template(n *ts.Node) *ir.Node {
	x := l.node(ir.KConcat, n)
	start, end := n.StartByte()+1, n.EndByte()-1
	lit := func(a, b uint32) {
		if b > a && int(b) <= len(l.src) {
			s := l.node(ir.KString, n)
			s.Text = string(l.src[a:b])
			x.Kids = append(x.Kids, s)
		}
	}
	at := start
	for _, c := range l.named(n) {
		if l.typ(c) != "template_substitution" {
			continue
		}
		lit(at, c.StartByte())
		x.Kids = append(x.Kids, l.node(ir.KUnion, c, l.all(c)...))
		at = c.EndByte()
	}
	lit(at, end)
	if len(x.Kids) == 1 && x.Kids[0].Kind == ir.KString {
		return x.Kids[0]
	}
	if len(x.Kids) == 0 {
		s := l.node(ir.KString, n)
		return s
	}
	return x
}

func (l *jsLower) call(n *ts.Node) *ir.Node {
	fnNode := l.field(n, "function")
	if fnNode == nil {
		fnNode = l.field(n, "constructor")
	}
	argsNode := l.field(n, "arguments")
	// require('x') and import('x') become import bindings
	if fnNode != nil && argsNode != nil {
		if name := fnNode.Text(l.src); name == "require" || name == "import" {
			if a := l.named(argsNode); len(a) == 1 && l.typ(a[0]) == "string" {
				x := l.node(ir.KImport, n)
				x.Name = moduleName(a[0].Text(l.src))
				return x
			}
		}
	}
	x := l.node(ir.KCall, n, l.lower(fnNode))
	if l.typ(n) == "new_expression" {
		x.Name = "new"
	}
	if argsNode != nil {
		if l.typ(argsNode) == "template_string" {
			x.Name = "tagged"
			x.Kids = append(x.Kids, l.template(argsNode))
		} else {
			x.Kids = append(x.Kids, l.all(argsNode)...)
		}
	}
	return x
}

func (l *jsLower) fn(n *ts.Node, name string) *ir.Node {
	x := l.node(ir.KFunc, n)
	x.Name = name
	if p := l.field(n, "parameter"); p != nil {
		x.Params = []*ir.Node{l.pattern(p)}
	} else if ps := l.field(n, "parameters"); ps != nil {
		for _, c := range l.named(ps) {
			if y := l.pattern(c); y != nil {
				x.Params = append(x.Params, y)
			}
		}
	}
	x.Kids = []*ir.Node{l.lower(l.field(n, "body"))}
	return x
}

func (l *jsLower) pattern(n *ts.Node) *ir.Node {
	if n == nil {
		return nil
	}
	switch l.typ(n) {
	case "identifier", "shorthand_property_identifier_pattern":
		x := l.ident(n, n.Text(l.src))
		return x
	case "required_parameter", "optional_parameter":
		return l.pattern(l.field(n, "pattern"))
	case "assignment_pattern", "object_assignment_pattern":
		return l.pattern(l.field(n, "left"))
	case "rest_pattern":
		if k := l.named(n); len(k) > 0 {
			return l.pattern(k[0])
		}
	case "object_pattern":
		x := l.node(ir.KPattern, n)
		for _, c := range l.named(n) {
			var key string
			var target *ir.Node
			switch l.typ(c) {
			case "shorthand_property_identifier_pattern":
				key, target = c.Text(l.src), l.pattern(c)
			case "pair_pattern":
				if k := l.field(c, "key"); k != nil {
					key = strings.Trim(k.Text(l.src), `"'`)
				}
				target = l.pattern(l.field(c, "value"))
			case "object_assignment_pattern":
				target = l.pattern(l.field(c, "left"))
				if target != nil {
					key = target.Name
				}
			default:
				if y := l.pattern(c); y != nil {
					x.Kids = append(x.Kids, y)
				}
				continue
			}
			p := l.node(ir.KPair, c, target)
			p.Name = key
			x.Kids = append(x.Kids, p)
		}
		return x
	case "array_pattern":
		x := l.node(ir.KList, n)
		for _, c := range l.named(n) {
			x.Kids = append(x.Kids, l.pattern(c))
		}
		return x
	}
	return nil
}

func (l *jsLower) imports(n *ts.Node) *ir.Node {
	src := l.field(n, "source")
	if src == nil {
		return nil
	}
	mod := moduleName(src.Text(l.src))
	b := l.node(ir.KBlock, n)
	bind := func(at *ts.Node, local, path string) {
		imp := l.node(ir.KImport, at)
		imp.Name = path
		b.Kids = append(b.Kids, l.node(ir.KAssign, at, l.ident(at, local), imp))
	}
	for _, clause := range l.named(n) {
		if l.typ(clause) != "import_clause" {
			continue
		}
		for _, c := range l.named(clause) {
			switch l.typ(c) {
			case "identifier":
				bind(c, c.Text(l.src), mod)
			case "namespace_import":
				if k := l.named(c); len(k) > 0 {
					bind(c, k[0].Text(l.src), mod)
				}
			case "named_imports":
				for _, s := range l.named(c) {
					name := l.field(s, "name")
					if name == nil {
						continue
					}
					local := name
					if a := l.field(s, "alias"); a != nil {
						local = a
					}
					bind(s, local.Text(l.src), mod+"."+name.Text(l.src))
				}
			}
		}
	}
	return b
}

func (l *jsLower) jsxAttr(n *ts.Node) *ir.Node {
	kids := l.named(n)
	if len(kids) < 2 || kids[0].Text(l.src) != "dangerouslySetInnerHTML" {
		return l.node(ir.KOther, n, l.all(n)...)
	}
	val := l.lower(kids[1]) // jsx_expression holding { __html: x }
	for val != nil && val.Kind != ir.KObject && len(val.Kids) == 1 {
		val = val.Kids[0]
	}
	if val != nil && val.Kind == ir.KObject {
		for _, p := range val.Kids {
			if p.Kind == ir.KPair && p.Name == "__html" {
				val = p.Kid(0)
				break
			}
		}
	}
	callee := l.ident(n, "jsx.dangerouslySetInnerHTML")
	return l.node(ir.KCall, n, callee, val)
}
