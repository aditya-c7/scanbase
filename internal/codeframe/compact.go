package codeframe

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mattn/go-runewidth"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/ui"
)

// Pill is the severity label: a filled tag in color, a padded word without.
func Pill(s finding.Severity, color bool) string {
	name := strings.ToUpper(string(s))
	if !color {
		return name
	}
	code := "1;38;5;255;48;5;239"
	switch s {
	case finding.SeverityCritical:
		code = "1;38;5;231;48;5;160"
	case finding.SeverityHigh:
		code = "1;38;5;231;48;5;131"
	case finding.SeverityMedium:
		code = "1;38;5;16;48;5;178"
	}
	return ui.Paint(true, code, " "+name+" ")
}

// Header is the single line naming a finding: severity, rule, title, location.
// The title gives way first so the location stays whole.
func Header(f finding.Finding, src Source, o Options, extra string) string {
	o = normalize(o)
	loc := location(f.File, f.Line, column(src, f.File, f.Line, f.Column, f.Snippet))
	if f.Tier != "" && f.Tier != finding.TierConfirmed {
		extra = strings.TrimSpace(string(f.Tier) + " " + extra)
	}
	pill := Pill(f.Severity, o.Color)
	rule := Clean(f.RuleID)
	title := Clean(Redact(f.Title))
	pillWidth := len(f.Severity)
	if o.Color {
		pillWidth += 2
	}
	used := pillWidth + runewidth.StringWidth(rule) + runewidth.StringWidth(loc) + 6
	if extra != "" {
		used += runewidth.StringWidth(extra) + 2
	}
	room := o.Width - used
	second := ""
	if room < runewidth.StringWidth(title) {
		room = o.Width - pillWidth - runewidth.StringWidth(rule) - 5
		second = "\n  " + ui.Paint(o.Color, ui.Accent, loc)
		loc = ""
	}
	out := pill + "  " + ui.Paint(o.Color, ui.Bold, rule) + "  " + runewidth.Truncate(title, max(8, room), "...")
	if loc != "" {
		out += "  " + ui.Paint(o.Color, ui.Accent, loc)
	}
	if extra != "" {
		out += "  " + ui.Paint(o.Color, ui.Muted, extra)
	}
	return out + second
}

// Sentence returns the first sentence of s.
func Sentence(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '.' && s[i+1] == ' ' && s[i+2] >= 'A' && s[i+2] <= 'Z' && !strings.HasSuffix(s[:i], "e.g") && !strings.HasSuffix(s[:i], "i.e") {
			return s[:i+1]
		}
	}
	return s
}

// renderCompact is the default view: header, one sentence, at most three
// source lines, a one-line flow and a one-line fix.
func renderCompact(f finding.Finding, src Source, o Options) string {
	var b strings.Builder
	b.WriteString(Header(f, src, o, "") + "\n")
	if why := Sentence(Clean(Redact(explain(f)))); why != "" {
		lines := strings.Split(wrap(why, o.Width-2, ""), "\n")
		if len(lines) > 2 {
			lines = []string{lines[0], runewidth.Truncate(strings.Join(lines[1:], " "), o.Width-2, "...")}
		}
		for _, l := range lines {
			b.WriteString("  " + l + "\n")
		}
	}
	var code strings.Builder
	snippet(&code, painter{o.Color}, trimmed{src}, f, f.File, f.Line, f.Column, f.Snippet, "", SeverityColor(f.Severity), o, 1)
	for _, l := range strings.Split(strings.TrimRight(code.String(), "\n"), "\n") {
		if l != "" {
			b.WriteString("  " + l + "\n")
		}
	}
	if len(f.Trace) > 1 {
		b.WriteString(compactFlow(f, src, o))
	}
	note := func(k, v string) {
		if v != "" {
			b.WriteString("  " + ui.Paint(o.Color, ui.Accent, k+":") + " " + runewidth.Truncate(v, max(20, o.Width-len(k)-4), "...") + "\n")
		}
	}
	note("fix", Sentence(Clean(Redact(HowToFix(f)))))
	note("suppressed", Clean(Redact(f.SuppressedReason)))
	return b.String()
}

// explain prefers rule-specific guidance, then the finding's own description,
// over the generic category text.
func explain(f finding.Finding) string {
	if g, ok := byRule[f.RuleID]; ok {
		return g.Why
	}
	if f.Description != "" {
		return f.Description
	}
	return Why(f)
}

// trimmed skips context lines that add nothing: blank, closing punctuation or
// hidden because they hold a secret.
type trimmed struct{ Source }

func (t trimmed) Hidden(file string, line int) bool {
	h, ok := t.Source.(hider)
	return ok && h.Hidden(file, line)
}

func (t trimmed) noise(file string, line int) bool {
	if t.Hidden(file, line) {
		return true
	}
	if t.Source == nil {
		return false
	}
	lines := t.Lines(file)
	return line >= 1 && line <= len(lines) && strings.Trim(lines[line-1], " \t\r{}()[];,") == ""
}

// compactFlow draws "flow: a (L1) -> b (L2)", wrapping only when it must.
func compactFlow(f finding.Finding, src Source, o Options) string {
	var hops []string
	prevLabel, prevFile := "", f.File
	n := len(f.Trace)
	for i, st := range f.Trace {
		if n > maxFlowSteps && i >= maxFlowSteps/2 && i < n-maxFlowSteps/2 {
			if i == maxFlowSteps/2 {
				hops = append(hops, "...")
			}
			continue
		}
		label := hopLabel(f, st, src)
		key := label + "\x00" + st.File + fmt.Sprint(st.Line)
		if key == prevLabel {
			continue
		}
		prevLabel = key
		at := fmt.Sprintf("L%d", st.Line)
		if st.File != prevFile {
			at = fmt.Sprintf("%s:%d", Clean(st.File), st.Line)
			prevFile = st.File
		}
		if st.Line > 0 {
			label += " (" + at + ")"
		}
		hops = append(hops, label)
	}
	const indent = "        "
	var b strings.Builder
	b.WriteString("  " + ui.Paint(o.Color, ui.Accent, "flow:") + " ")
	width := 8
	for i, h := range hops {
		w := runewidth.StringWidth(h)
		if i > 0 {
			if width+4+w > o.Width {
				b.WriteString("\n" + indent + "-> ")
				width = len(indent) + 3
			} else {
				b.WriteString(" -> ")
				width += 4
			}
		}
		b.WriteString(h)
		width += w
	}
	return b.String() + "\n"
}

// tierSuffix is the "(confirmed/high)" tail combo steps carry.
var tierSuffix = regexp.MustCompile(`\s*\((confirmed|likely|review)(/\w+)?\)$`)

// hopLabel names one trace step: the assigned variable, or the expression at
// the step's column with call arguments elided.
func hopLabel(f finding.Finding, st finding.TraceStep, src Source) string {
	if _, name, ok := strings.Cut(st.Message, "assigned to "); ok && !strings.Contains(name, " ") {
		return Clean(name)
	}
	if h, ok := src.(hider); (ok && h.Hidden(st.File, st.Line)) || IsSecret(f) {
		return string(st.Kind)
	}
	line := ""
	if src != nil {
		if lines := src.Lines(st.File); st.Line > 0 && st.Line <= len(lines) {
			line = lines[st.Line-1]
		}
	}
	if st.Column > 0 && st.Column <= len(line) {
		if expr := expression(line[st.Column-1:]); expr != "" {
			return runewidth.Truncate(Clean(Redact(expr)), 40, "...")
		}
	}
	text := st.Message
	text = tierSuffix.ReplaceAllString(text, "")
	if text == "" {
		text = st.Code
	}
	if text == "" {
		text = string(st.Kind)
	}
	return runewidth.Truncate(expand(Redact(strings.TrimSpace(text))), 48, "...")
}

// expression reads a leading dotted chain such as r.URL.Query().Get().
func expression(s string) string {
	ident := func(c byte) bool {
		return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	var b strings.Builder
	i := 0
	for i < len(s) && ident(s[i]) {
		for i < len(s) && ident(s[i]) {
			b.WriteByte(s[i])
			i++
		}
		for i < len(s) && (s[i] == '(' || s[i] == '[') {
			open, shut := s[i], byte(')')
			if open == '[' {
				shut = ']'
			}
			depth := 0
			for ; i < len(s); i++ {
				if s[i] == open {
					depth++
				} else if s[i] == shut {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			i++
			b.WriteByte(open)
			b.WriteByte(shut)
		}
		if i+1 < len(s) && s[i] == '.' && ident(s[i+1]) {
			b.WriteByte('.')
			i++
		} else {
			break
		}
	}
	return b.String()
}
