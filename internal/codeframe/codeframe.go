// Package codeframe renders compiler-style diagnostics for findings.
package codeframe

import (
	"fmt"
	"strings"

	"github.com/mattn/go-runewidth"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Options controls rendering.
type Options struct {
	Color   bool
	Width   int  // terminal width; 0 means 100
	Context int  // lines around the primary line; 0 means 2
	Compact bool // one line per flow step
	NoWhy   bool // omit "why it matters" (already shown for this rule)
}

const maxFlowSteps = 12

// Span returns the byte range to underline in line. col is a 1-based byte
// column; when it is unknown the trimmed snippet, else the trimmed line, is used.
func Span(line string, col int, snippet string) (int, int) {
	trimEnd := len(strings.TrimRight(line, " \t\r"))
	start := len(line) - len(strings.TrimLeft(line, " \t"))
	snip := strings.TrimSpace(snippet)
	idx := -1
	if snip != "" {
		idx = strings.Index(line, snip)
	}
	if col > 0 && col <= len(line) {
		s := col - 1
		if idx >= 0 && s >= idx && s < idx+len(snip) {
			return s, idx + len(snip)
		}
		if trimEnd > s {
			return s, trimEnd
		}
		return s, s + 1
	}
	if idx >= 0 {
		return idx, idx + len(snip)
	}
	if trimEnd <= start {
		return start, start + 1
	}
	return start, trimEnd
}

type painter struct{ on bool }

func (p painter) do(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// SeverityColor is the ANSI code used for a severity.
func SeverityColor(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical:
		return "1;35"
	case finding.SeverityHigh:
		return "1;31"
	case finding.SeverityMedium:
		return "1;33"
	}
	return "1;34"
}

// Clean makes untrusted text safe for a terminal: no control sequences.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t':
			return ' '
		case r < 0x20 || (r >= 0x7f && r < 0xa0):
			return -1
		}
		return r
	}, s)
}

func expand(s string) string { return Clean(strings.ReplaceAll(s, "\t", "    ")) }

func display(s string) int { return runewidth.StringWidth(expand(s)) }

type hider interface{ Hidden(string, int) bool }

// snippet writes numbered source around line with a caret underline.
func snippet(b *strings.Builder, p painter, src Source, f finding.Finding, file string, line, col int, code, label, color string, o Options, context int) {
	var lines []string
	if src != nil {
		lines = src.Lines(file)
	}
	secret := IsSecret(f)
	if line < 1 || line > len(lines) || secret || strings.HasPrefix(f.RuleID, "secret.history.") {
		text := code
		if text == "" {
			text = f.Snippet
		}
		if text == "" {
			return
		}
		n := max(line, 1)
		w := len(fmt.Sprint(n))
		text = expand(Redact(strings.TrimSpace(text)))
		text = runewidth.Truncate(text, max(20, o.Width-w-4), "...")
		fmt.Fprintf(b, "%s %s\n", p.do("2", fmt.Sprintf("%*d |", w, n)), text)
		fmt.Fprintf(b, "%s %s %s\n", p.do("2", strings.Repeat(" ", w)+" |"), p.do(color, strings.Repeat("^", max(1, runewidth.StringWidth(text)))), label)
		return
	}
	from, to := max(1, line-context), min(len(lines), line+context)
	for to > line && strings.TrimSpace(lines[to-1]) == "" {
		to--
	}
	w := len(fmt.Sprint(to))
	avail := max(20, o.Width-w-4)
	s, e := Span(lines[line-1], col, code)
	s = min(s, len(lines[line-1]))
	e = min(max(e, s), len(lines[line-1]))
	pad := display(lines[line-1][:s])
	width := max(1, display(lines[line-1][s:e]))
	offset := 0
	if pad+min(width, 20) > avail {
		offset = max(0, pad-avail/4)
	}
	for n := from; n <= to; n++ {
		raw := lines[n-1]
		if h, ok := src.(hider); ok && h.Hidden(file, n) {
			raw = "[line hidden: contains a secret]"
		}
		text := expand(Redact(raw))
		if offset > 0 {
			text = "..." + runewidth.TruncateLeft(text, offset+3, "")
		}
		text = runewidth.Truncate(text, avail, "...")
		fmt.Fprintf(b, "%s %s\n", p.do("2", fmt.Sprintf("%*d |", w, n)), text)
		if n == line {
			at := pad - offset
			carets := max(1, min(width, avail-at))
			row := strings.Repeat(" ", max(0, at)) + p.do(color, strings.Repeat("^", carets))
			if label != "" {
				row += " " + p.do(color, label)
			}
			fmt.Fprintf(b, "%s %s\n", p.do("2", strings.Repeat(" ", w)+" |"), row)
		}
	}
}

func location(file string, line, col int) string {
	if line < 1 {
		return Clean(file)
	}
	if col < 1 {
		col = 1
	}
	return fmt.Sprintf("%s:%d:%d", Clean(file), line, col)
}

func column(src Source, file string, line, col int, code string) int {
	if col > 0 || src == nil {
		return col
	}
	lines := src.Lines(file)
	if line < 1 || line > len(lines) {
		return 0
	}
	s, _ := Span(lines[line-1], 0, code)
	return s + 1
}

func normalize(o Options) Options {
	if o.Width <= 0 {
		o.Width = 100
	}
	o.Width = max(o.Width, 40)
	if o.Context <= 0 {
		o.Context = 2
	}
	return o
}

// Render draws one finding: header, location, code frame, taint flow, why and fix.
func Render(f finding.Finding, src Source, o Options) string {
	o = normalize(o)
	p := painter{o.Color}
	color := SeverityColor(f.Severity)
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s  %s", p.do(color, strings.ToUpper(string(f.Severity))), p.do("1", Clean(f.RuleID)), Clean(Redact(f.Title)))
	if f.Tier != "" {
		fmt.Fprintf(&b, "  %s", p.do("2", fmt.Sprintf("%s p%d", f.Tier, f.Priority)))
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "  %s %s\n", p.do("36", "-->"), location(f.File, f.Line, column(src, f.File, f.Line, f.Column, f.Snippet)))
	snippet(&b, p, src, f, f.File, f.Line, f.Column, f.Snippet, "", color, o, o.Context)
	if len(f.Trace) > 1 {
		b.WriteString(Flow(f, src, o))
	}
	note := func(k, v string) {
		if v == "" {
			return
		}
		fmt.Fprintf(&b, "  %s %s\n", p.do("36", "= "+k+":"), wrap(Clean(Redact(v)), o.Width-12, strings.Repeat(" ", 10)))
	}
	if !o.NoWhy {
		note("why", Why(f))
	}
	note("fix", HowToFix(f))
	ref := strings.TrimSpace(f.CWE + "  " + f.OWASP)
	if fp := f.Fingerprint; fp != "" {
		ref = strings.TrimSpace(ref + "  #" + fp[:min(8, len(fp))])
	}
	note("ref", ref)
	if f.SuppressedReason != "" {
		note("suppressed", f.SuppressedReason)
	}
	return b.String()
}

// Flow draws the numbered source to sink path, across files.
func Flow(f finding.Finding, src Source, o Options) string {
	if len(f.Trace) == 0 {
		return ""
	}
	o = normalize(o)
	p := painter{o.Color}
	var b strings.Builder
	fmt.Fprintf(&b, "  %s\n", p.do("36", "= flow:"))
	n := len(f.Trace)
	prev := f.File
	for i, st := range f.Trace {
		if n > maxFlowSteps && i >= maxFlowSteps/2 && i < n-maxFlowSteps/2 {
			if i == maxFlowSteps/2 {
				fmt.Fprintf(&b, "    ... %d steps ...\n", n-maxFlowSteps)
			}
			continue
		}
		if st.File != prev {
			fmt.Fprintf(&b, "  %s %s\n", p.do("36", ":::"), Clean(st.File))
			prev = st.File
		}
		fmt.Fprintf(&b, "  [%d] %-11s %s\n", i+1, st.Kind, location(st.File, st.Line, column(src, st.File, st.Line, st.Column, st.Code)))
		color := "36"
		if st.Kind == finding.TraceSink {
			color = SeverityColor(f.Severity)
		}
		if o.Compact {
			code := st.Code
			if code == "" && src != nil {
				if lines := src.Lines(st.File); st.Line > 0 && st.Line <= len(lines) {
					code = lines[st.Line-1]
				}
			}
			if h, ok := src.(hider); (ok && h.Hidden(st.File, st.Line)) || IsSecret(f) {
				code = st.Code
			}
			fmt.Fprintf(&b, "      %s\n", runewidth.Truncate(expand(Redact(strings.TrimSpace(code))), max(20, o.Width-6), "..."))
			continue
		}
		// A secret finding prints only its redacted snippet.
		tmp := f
		if st.File != f.File || st.Line != f.Line {
			tmp.Snippet = st.Code
		}
		snippet(&b, p, src, tmp, st.File, st.Line, st.Column, st.Code, Clean(Redact(st.Message)), color, o, 0)
	}
	return b.String()
}

func wrap(s string, width int, indent string) string {
	width = max(width, 20)
	var out []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			if line != "" && runewidth.StringWidth(line)+1+runewidth.StringWidth(word) > width {
				out = append(out, line)
				line = ""
			}
			if line != "" {
				line += " "
			}
			line += word
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n"+indent)
}
