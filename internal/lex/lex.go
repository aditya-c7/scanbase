package lex

import "unicode"

// Kind classifies a lexical span.
type Kind int

const (
	Code Kind = iota
	LineComment
	BlockComment
	StringLiteral
	TemplateLiteral
	RegexLiteral
)

func (k Kind) String() string {
	switch k {
	case LineComment:
		return "line_comment"
	case BlockComment:
		return "block_comment"
	case StringLiteral:
		return "string_literal"
	case TemplateLiteral:
		return "template_literal"
	case RegexLiteral:
		return "regex_literal"
	default:
		return "code"
	}
}

// Token is a classified byte range with 1-based line/column.
type Token struct {
	Kind       Kind
	Start, End int
	Line, Col  int
	Text       string
}

// Lang selects a lexer.
type Lang string

const (
	LangJS     Lang = "js"
	LangPython Lang = "python"
	LangGo     Lang = "go"
)

// Lex tokenizes src for the given language.
func Lex(lang Lang, src []byte) []Token {
	switch lang {
	case LangPython:
		return lexPython(src)
	case LangGo:
		return lexGo(src)
	default:
		return lexJS(src)
	}
}

// CodeMask returns a copy of src where non-code bytes are spaces and newlines are preserved.
// Template ${...} expressions remain as code.
func CodeMask(lang Lang, src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	for _, tok := range Lex(lang, src) {
		if tok.Kind == Code {
			continue
		}
		for i := tok.Start; i < tok.End && i < len(out); i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	return out
}

// KindAt returns the token kind covering byte offset off.
func KindAt(tokens []Token, off int) Kind {
	for _, tok := range tokens {
		if off >= tok.Start && off < tok.End {
			return tok.Kind
		}
	}
	return Code
}

type cursor struct {
	src  []byte
	i    int
	line int
	col  int
}

func (c *cursor) eof() bool { return c.i >= len(c.src) }
func (c *cursor) peek() byte {
	if c.eof() {
		return 0
	}
	return c.src[c.i]
}
func (c *cursor) peek2() byte {
	if c.i+1 >= len(c.src) {
		return 0
	}
	return c.src[c.i+1]
}
func (c *cursor) advance() byte {
	if c.eof() {
		return 0
	}
	b := c.src[c.i]
	c.i++
	if b == '\n' {
		c.line++
		c.col = 1
	} else {
		c.col++
	}
	return b
}

func (c *cursor) emit(kind Kind, start, startLine, startCol int, out *[]Token) {
	if c.i <= start {
		return
	}
	*out = append(*out, Token{
		Kind:  kind,
		Start: start,
		End:   c.i,
		Line:  startLine,
		Col:   startCol,
		Text:  string(c.src[start:c.i]),
	})
}

func lexJS(src []byte) []Token {
	c := &cursor{src: src, line: 1, col: 1}
	var out []Token
	codeStart, codeLine, codeCol := 0, 1, 1
	flushCode := func() {
		c.emit(Code, codeStart, codeLine, codeCol, &out)
	}
	prevCode := byte(0)
	for !c.eof() {
		b := c.peek()
		// line comment
		if b == '/' && c.peek2() == '/' {
			flushCode()
			start, sl, sc := c.i, c.line, c.col
			for !c.eof() && c.peek() != '\n' {
				c.advance()
			}
			c.emit(LineComment, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			continue
		}
		// block comment
		if b == '/' && c.peek2() == '*' {
			flushCode()
			start, sl, sc := c.i, c.line, c.col
			c.advance()
			c.advance()
			for !c.eof() {
				if c.peek() == '*' && c.peek2() == '/' {
					c.advance()
					c.advance()
					break
				}
				c.advance()
			}
			c.emit(BlockComment, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			continue
		}
		// strings
		if b == '"' || b == '\'' {
			flushCode()
			start, sl, sc := c.i, c.line, c.col
			quote := c.advance()
			for !c.eof() {
				ch := c.advance()
				if ch == '\\' {
					c.advance()
					continue
				}
				if ch == quote || ch == '\n' {
					break
				}
			}
			c.emit(StringLiteral, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			prevCode = quote
			continue
		}
		// template literal, with ${} as code
		if b == '`' {
			flushCode()
			start, sl, sc := c.i, c.line, c.col
			c.advance()
			for !c.eof() {
				ch := c.peek()
				if ch == '\\' {
					c.advance()
					c.advance()
					continue
				}
				if ch == '`' {
					c.advance()
					break
				}
				if ch == '$' && c.peek2() == '{' {
					// close template chunk, emit ${ as code, then nested until }
					c.emit(TemplateLiteral, start, sl, sc, &out)
					exprStart, el, ec := c.i, c.line, c.col
					c.advance()
					c.advance()
					depth := 1
					for !c.eof() && depth > 0 {
						// reuse a mini scan: strings inside expr stay in the code span for simplicity,
						// but nested templates are rare in sinks.
						nch := c.advance()
						if nch == '{' {
							depth++
						} else if nch == '}' {
							depth--
						}
					}
					c.emit(Code, exprStart, el, ec, &out)
					start, sl, sc = c.i, c.line, c.col
					continue
				}
				c.advance()
			}
			if c.i > start {
				c.emit(TemplateLiteral, start, sl, sc, &out)
			}
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			prevCode = '`'
			continue
		}
		// regex literal
		if b == '/' && regexAllowed(prevCode) {
			flushCode()
			start, sl, sc := c.i, c.line, c.col
			c.advance()
			inClass := false
			for !c.eof() {
				ch := c.advance()
				if ch == '\\' {
					c.advance()
					continue
				}
				if ch == '[' {
					inClass = true
				} else if ch == ']' {
					inClass = false
				} else if ch == '/' && !inClass {
					break
				} else if ch == '\n' {
					break
				}
			}
			for !c.eof() && unicode.IsLetter(rune(c.peek())) {
				c.advance()
			}
			c.emit(RegexLiteral, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			prevCode = '/'
			continue
		}
		if !unicode.IsSpace(rune(b)) {
			prevCode = b
		}
		c.advance()
	}
	flushCode()
	return out
}

func regexAllowed(prev byte) bool {
	switch prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '^', '~', '<', '>', '\n':
		return true
	}
	return false
}

func lexPython(src []byte) []Token {
	c := &cursor{src: src, line: 1, col: 1}
	var out []Token
	codeStart, codeLine, codeCol := 0, 1, 1
	flush := func() { c.emit(Code, codeStart, codeLine, codeCol, &out) }
	for !c.eof() {
		b := c.peek()
		if b == '#' {
			flush()
			start, sl, sc := c.i, c.line, c.col
			for !c.eof() && c.peek() != '\n' {
				c.advance()
			}
			c.emit(LineComment, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			continue
		}
		if b == '"' || b == '\'' {
			flush()
			start, sl, sc := c.i, c.line, c.col
			quote := b
			triple := c.i+2 < len(src) && src[c.i+1] == quote && src[c.i+2] == quote
			if triple {
				c.advance()
				c.advance()
				c.advance()
				for !c.eof() {
					if c.peek() == quote && c.i+2 < len(src) && src[c.i+1] == quote && src[c.i+2] == quote {
						c.advance()
						c.advance()
						c.advance()
						break
					}
					if c.peek() == '\\' {
						c.advance()
					}
					c.advance()
				}
			} else {
				c.advance()
				for !c.eof() {
					ch := c.advance()
					if ch == '\\' {
						c.advance()
						continue
					}
					if ch == quote || ch == '\n' {
						break
					}
				}
			}
			c.emit(StringLiteral, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			continue
		}
		c.advance()
	}
	flush()
	return out
}

func lexGo(src []byte) []Token {
	// Go uses the same comment/string rules as JS without regex/templates.
	c := &cursor{src: src, line: 1, col: 1}
	var out []Token
	codeStart, codeLine, codeCol := 0, 1, 1
	flush := func() { c.emit(Code, codeStart, codeLine, codeCol, &out) }
	for !c.eof() {
		b := c.peek()
		if b == '/' && c.peek2() == '/' {
			flush()
			start, sl, sc := c.i, c.line, c.col
			for !c.eof() && c.peek() != '\n' {
				c.advance()
			}
			c.emit(LineComment, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			continue
		}
		if b == '/' && c.peek2() == '*' {
			flush()
			start, sl, sc := c.i, c.line, c.col
			c.advance()
			c.advance()
			for !c.eof() {
				if c.peek() == '*' && c.peek2() == '/' {
					c.advance()
					c.advance()
					break
				}
				c.advance()
			}
			c.emit(BlockComment, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			continue
		}
		if b == '"' || b == '\'' || b == '`' {
			flush()
			start, sl, sc := c.i, c.line, c.col
			quote := c.advance()
			for !c.eof() {
				ch := c.advance()
				if quote != '`' && ch == '\\' {
					c.advance()
					continue
				}
				if ch == quote {
					break
				}
			}
			c.emit(StringLiteral, start, sl, sc, &out)
			codeStart, codeLine, codeCol = c.i, c.line, c.col
			continue
		}
		c.advance()
	}
	flush()
	return out
}

// LineCol converts a byte offset to 1-based line/col.
func LineCol(src []byte, off int) (int, int) {
	line, col := 1, 1
	if off > len(src) {
		off = len(src)
	}
	for i := 0; i < off; i++ {
		if src[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}
