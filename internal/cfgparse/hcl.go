package cfgparse

import "strings"

// Attr is one HCL assignment; Value is the raw expression text.
type Attr struct {
	Name  string
	Value string
	Line  int
}

// Block is an HCL block.
type Block struct {
	Type   string
	Labels []string
	Line   int
	Attrs  []Attr
	Blocks []*Block
}

// Attr returns the named attribute.
func (b *Block) Attr(name string) (Attr, bool) {
	for _, a := range b.Attrs {
		if a.Name == name {
			return a, true
		}
	}
	return Attr{}, false
}

// Label returns label i or "".
func (b *Block) Label(i int) string {
	if i < len(b.Labels) {
		return b.Labels[i]
	}
	return ""
}

type hcl struct {
	s    string
	i    int
	line int
}

// HCL parses a Terraform file into its top-level blocks. It never evaluates expressions.
func HCL(src []byte) *Block {
	p := &hcl{s: string(src), line: 1}
	root := &Block{}
	for p.i < len(p.s) {
		p.body(root, 0)
		if p.i < len(p.s) {
			p.i++ // stray brace
		}
	}
	return root
}

func (p *hcl) skip() {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '\n':
			p.line++
			p.i++
		case c == ' ' || c == '\t' || c == '\r' || c == ',':
			p.i++
		case c == '#' || strings.HasPrefix(p.s[p.i:], "//"):
			p.toEOL()
		case strings.HasPrefix(p.s[p.i:], "/*"):
			end := strings.Index(p.s[p.i+2:], "*/")
			if end < 0 {
				p.i = len(p.s)
				return
			}
			p.line += strings.Count(p.s[p.i:p.i+end+4], "\n")
			p.i += end + 4
		default:
			return
		}
	}
}

func (p *hcl) toEOL() {
	for p.i < len(p.s) && p.s[p.i] != '\n' {
		p.i++
	}
}

func (p *hcl) word() string {
	if p.i < len(p.s) && p.s[p.i] == '"' {
		start := p.i + 1
		p.str()
		p.i = min(p.i, len(p.s))
		if p.i-1 >= start {
			return p.s[start : p.i-1]
		}
		return ""
	}
	start := p.i
	for p.i < len(p.s) && !strings.ContainsRune(" \t\r\n{}=\"", rune(p.s[p.i])) {
		p.i++
	}
	return p.s[start:p.i]
}

func (p *hcl) str() {
	for p.i++; p.i < len(p.s); p.i++ {
		switch p.s[p.i] {
		case '\\':
			p.i++
		case '"':
			p.i++
			return
		case '\n':
			return
		}
	}
}

// expr consumes an expression up to a newline at bracket depth zero.
func (p *hcl) expr() string {
	var out strings.Builder
	depth := 0
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			start := p.i
			p.str()
			out.WriteString(p.s[start:min(p.i, len(p.s))])
			continue
		case strings.HasPrefix(p.s[p.i:], "<<"):
			start := p.i
			p.toEOL()
			tag := strings.TrimSpace(strings.TrimLeft(p.s[start:p.i], "<-"))
			for p.i < len(p.s) {
				p.i++
				p.line++
				ls := p.i
				p.toEOL()
				if strings.TrimSpace(p.s[ls:p.i]) == tag {
					break
				}
			}
			out.WriteString(p.s[start:min(p.i, len(p.s))])
			continue
		case c == '#' || strings.HasPrefix(p.s[p.i:], "//"):
			p.toEOL()
			continue
		case c == '{' || c == '[' || c == '(':
			depth++
		case c == '}' || c == ']' || c == ')':
			if depth == 0 {
				return strings.TrimSpace(out.String())
			}
			depth--
		case c == '\n':
			if depth == 0 {
				return strings.TrimSpace(out.String())
			}
			p.line++
		}
		out.WriteByte(c)
		p.i++
	}
	return strings.TrimSpace(out.String())
}

func (p *hcl) body(b *Block, depth int) {
	for {
		p.skip()
		if p.i >= len(p.s) || p.s[p.i] == '}' {
			return
		}
		line := p.line
		start := p.i
		name := p.word()
		if p.i == start {
			p.i++
			continue
		}
		var labels []string
		for {
			for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
				p.i++
			}
			if p.i >= len(p.s) || p.s[p.i] == '\n' || p.s[p.i] == '}' {
				break
			}
			if p.s[p.i] == '=' {
				p.i++
				for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
					p.i++
				}
				b.Attrs = append(b.Attrs, Attr{Name: name, Value: p.expr(), Line: line})
				break
			}
			if p.s[p.i] == '{' {
				p.i++
				c := &Block{Type: name, Labels: labels, Line: line}
				if depth < 40 {
					p.body(c, depth+1)
				}
				if p.i < len(p.s) {
					p.i++
				}
				b.Blocks = append(b.Blocks, c)
				break
			}
			before := p.i
			labels = append(labels, p.word())
			if p.i == before {
				p.i++
			}
		}
	}
}
