// Package cfgparse holds dependency-free structural helpers for configuration files.
package cfgparse

import (
	"bytes"
	"path"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/lex"
)

// File is one scanned file. Path is what findings report; Rel is slash-separated and root relative.
type File struct {
	Path    string
	Rel     string
	Content []byte
	Lines   []string
}

// NewFile builds a File from in-memory content.
func NewFile(rel, content string) File {
	return File{Path: rel, Rel: rel, Content: []byte(content), Lines: finding.Lines([]byte(content))}
}

// Snip returns the trimmed 1-based line.
func (f File) Snip(line int) string {
	if line < 1 || line > len(f.Lines) {
		return ""
	}
	return strings.TrimSpace(f.Lines[line-1])
}

// Issue builds a finding. Confidence drives the tier: high=confirmed, medium=likely, low=review.
func (f File) Issue(line int, rule string, sev finding.Severity, conf finding.Confidence, cat finding.Category, cwe, title, desc, fix string) finding.Finding {
	if line < 1 {
		line = 1
	}
	out := finding.Finding{
		RuleID: rule, Severity: sev, Confidence: conf, Category: cat, CWE: cwe,
		Title: title, Description: desc, Remediation: fix,
		File: f.Path, Line: line, Snippet: f.Snip(line),
		Evidence: []string{"matched rule " + rule},
	}
	if conf == finding.ConfidenceLow {
		out.Tier = finding.TierReview
	}
	return out
}

func lang(rel string) (lex.Lang, bool) {
	switch strings.ToLower(path.Ext(rel)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
		return lex.LangJS, true
	case ".py":
		return lex.LangPython, true
	case ".go":
		return lex.LangGo, true
	}
	return "", false
}

// IsSource reports whether rel is JS/TS, Python or Go.
func IsSource(rel string) bool {
	_, ok := lang(rel)
	return ok
}

// StripComments blanks comments and Python docstrings, preserving offsets and newlines.
// Ordinary string literals are kept. For non-source files, full-line # comments are blanked.
func StripComments(rel string, src []byte) []byte {
	out := append([]byte(nil), src...)
	blank := func(a, b int) {
		for i := a; i < b && i < len(out); i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	l, ok := lang(rel)
	if !ok {
		off := 0
		for _, line := range strings.SplitAfter(string(src), "\n") {
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") {
				blank(off, off+len(line))
			}
			off += len(line)
		}
		return out
	}
	for _, t := range lex.Lex(l, src) {
		switch t.Kind {
		case lex.LineComment, lex.BlockComment:
			blank(t.Start, t.End)
		case lex.StringLiteral, lex.TemplateLiteral:
			if l == lex.LangPython && isDocstring(src, t.Start, t.End) {
				blank(t.Start, t.End)
			}
		}
	}
	return out
}

// isDocstring reports a triple-quoted string that starts its own line.
func isDocstring(src []byte, start, end int) bool {
	if start < 0 || end > len(src) || start >= end {
		return false
	}
	body := strings.TrimLeft(string(src[start:end]), "rRbBuUfF")
	q := start
	if !strings.HasPrefix(body, `"""`) && !strings.HasPrefix(body, "'''") {
		// The lexer may start the token after the prefix or split quotes.
		return false
	}
	for q > 0 && strings.ContainsRune("rRbBuUfF", rune(src[q-1])) {
		q--
	}
	for q > 0 && (src[q-1] == ' ' || src[q-1] == '\t') {
		q--
	}
	return q == 0 || src[q-1] == '\n'
}

// CodeOnly blanks comments and all string contents; used for bracket matching.
func CodeOnly(rel string, src []byte) []byte {
	if l, ok := lang(rel); ok {
		return lex.CodeMask(l, src)
	}
	return src
}

// Match returns the index of the bracket closing the one at open, or len(s)-1.
func Match(s []byte, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(s) - 1
}

// LineOf converts a byte offset to a 1-based line.
func LineOf(s []byte, off int) int {
	if off > len(s) {
		off = len(s)
	}
	return bytes.Count(s[:off], []byte{'\n'}) + 1
}

var manifests = map[string]bool{
	"package.json": true, "go.mod": true, "pyproject.toml": true, "requirements.txt": true,
	"setup.py": true, "Cargo.toml": true, "Gemfile": true, "composer.json": true,
}

// Projects maps a file to the deepest ancestor directory holding a package manifest.
type Projects map[string]bool

// NewProjects indexes manifest directories.
func NewProjects(rels []string) Projects {
	p := Projects{}
	for _, r := range rels {
		r = filepath.ToSlash(r)
		if manifests[path.Base(r)] {
			p[path.Dir(r)] = true
		}
	}
	return p
}

// Of returns the project directory for rel ("." when none).
func (p Projects) Of(rel string) string {
	d := path.Dir(filepath.ToSlash(rel))
	for d != "." && d != "/" {
		if p[d] {
			return d
		}
		d = path.Dir(d)
	}
	return "."
}

// NonProduction reports test, example, docs, vendored or generated paths.
func NonProduction(rel string) bool {
	rel = filepath.ToSlash(rel)
	if finding.TestPath(rel) {
		return true
	}
	p := "/" + strings.ToLower(rel)
	for _, s := range []string{"/testdata/", "/examples/", "/example/", "/docs/", "/doc/", "/vendor/", "/node_modules/", "/dist/", "/__generated__/", "/generated/", "/samples/"} {
		if strings.Contains(p, s) {
			return true
		}
	}
	return strings.Contains(p, ".min.") || strings.Contains(p, ".generated.")
}
