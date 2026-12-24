// Package report renders scan results as text, JSON, SARIF, Markdown and HTML.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/ui"
)

// Version is the scanbase release.
const Version = "3.0.0"

// Options tunes rendering.
type Options struct {
	Color      bool
	ShowReview bool // include review-tier findings in text output
	Verbose    bool // one frame per finding instead of grouping repeats
	Width      int
}

// Formats lists the accepted output formats.
var Formats = []string{"text", "json", "sarif", "md", "markdown", "html", "github"}

// ValidFormat reports whether format is supported.
func ValidFormat(format string) bool {
	for _, f := range Formats {
		if strings.EqualFold(f, format) {
			return true
		}
	}
	return false
}

// Write renders findings in the requested format.
func Write(w io.Writer, format string, res engine.ScanResult, color bool) error {
	return WriteOptions(w, format, res, Options{Color: color, ShowReview: true})
}

// WriteOptions renders findings with explicit options.
func WriteOptions(w io.Writer, format string, res engine.ScanResult, o Options) error {
	switch strings.ToLower(format) {
	case "json":
		return writeJSON(w, res)
	case "sarif":
		return writeSARIF(w, res)
	case "md", "markdown":
		return writeMD(w, res)
	case "html":
		return writeHTML(w, res)
	case "github":
		return writeGitHub(w, res)
	case "", "text":
		return writeText(w, res, o)
	}
	return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
}

// noDash keeps generated reports free of long dashes.
var noDash = strings.NewReplacer("\u2014", "-", "\u2013", "-")

// clean returns a copy of fs with credential-looking values masked.
func clean(fs []engine.Finding) []engine.Finding {
	out := make([]engine.Finding, len(fs))
	for i, f := range fs {
		f.Snippet = codeframe.Redact(f.Snippet)
		f.FixSnippet = codeframe.Redact(f.FixSnippet)
		f.FixDiff = codeframe.Redact(f.FixDiff)
		if f.Trace != nil {
			tr := append([]engine.TraceStep(nil), f.Trace...)
			for j := range tr {
				tr[j].Code = codeframe.Redact(tr[j].Code)
			}
			f.Trace = tr
		}
		out[i] = f
	}
	return out
}

func sources(res engine.ScanResult) *codeframe.Files {
	return codeframe.NewFiles(res.Root, res.Sources, res.Findings)
}

func writeJSON(w io.Writer, res engine.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	a := BuildAudit(res)
	out := map[string]any{
		"tool":       "scanbase",
		"version":    Version,
		"root":       res.Root,
		"files":      res.Files,
		"duration":   res.Duration.String(),
		"grade":      gradeJSON(res, a.Grade),
		"incomplete": res.Incomplete,
		"risk":       a.Risk,
		"counts":     engine.Counts(res.Findings),
		"warnings":   res.Warnings,
		"surface":    res.Surface,
		"phases":     res.Phases,
		"findings":   clean(res.Findings),
	}
	if res.Diff != nil {
		out["diff"] = res.Diff
	}
	if len(res.Skipped) > 0 {
		out["skipped"] = res.Skipped
	}
	return enc.Encode(out)
}

type tally struct{ confirmed, likely, review, suppressed int }

func tiers(fs []engine.Finding) tally {
	var t tally
	for _, f := range fs {
		switch f.Tier {
		case finding.TierConfirmed:
			t.confirmed++
		case finding.TierLikely:
			t.likely++
		case finding.TierReview:
			t.review++
		case finding.TierSuppressed:
			t.suppressed++
		}
	}
	return t
}

// DiffLine summarises a diff-mode scan, or returns "".
func DiffLine(res engine.ScanResult) string {
	d := res.Diff
	if d == nil {
		return ""
	}
	base := d.Base
	if d.MergeBase != "" {
		base += " (merge-base " + d.MergeBase[:min(8, len(d.MergeBase))] + ")"
	}
	return fmt.Sprintf("diff vs %s  changed files %d  new %d  existing hidden %d", base, d.ChangedFiles, d.New, d.Existing)
}

// Summary is the one-line scan result.
func Summary(res engine.ScanResult) string {
	a := BuildAudit(res)
	t := tiers(res.Findings)
	grade := a.Grade
	if res.IsIncomplete() {
		grade = "incomplete"
	}
	return fmt.Sprintf("Grade %s  risk %d/100  confirmed %d  likely %d  review %d  suppressed %d  files %d  findings %d  %s",
		grade, a.Risk, t.confirmed, t.likely, t.review, t.suppressed, res.Files, len(res.Findings), res.Duration.Round(time.Millisecond))
}

func gradeJSON(res engine.ScanResult, grade string) any {
	if res.IsIncomplete() {
		return nil
	}
	return grade
}

func writeText(w io.Writer, res engine.ScanResult, o Options) error {
	var b strings.Builder
	p := func(code, s string) string { return paint(o.Color, code, s) }
	a := BuildAudit(res)
	width := o.Width
	if width <= 0 {
		width = 100
	}
	fmt.Fprintf(&b, "%s %s  %s\n", p(ui.Bold, "Scanbase"), p(ui.Muted, Version), p(ui.Muted, codeframe.Clean(res.Root)))
	summary := Summary(res)
	if i := strings.Index(summary, "  suppressed "); i >= 0 && width < 120 {
		// Narrow terminals keep the grade line short.
		t := tiers(res.Findings)
		grade := a.Grade
		if res.IsIncomplete() {
			grade = "incomplete"
		}
		summary = fmt.Sprintf("Grade %s  risk %d/100  confirmed %d  likely %d  review %d  files %d  %s",
			grade, a.Risk, t.confirmed, t.likely, t.review, res.Files, res.Duration.Round(time.Millisecond))
	}
	fmt.Fprintln(&b, "  "+summary)
	count := func(code, name string, n int) string {
		if n == 0 {
			code = ui.Muted
		}
		return p(code, fmt.Sprintf("%s %d", name, n))
	}
	fmt.Fprintf(&b, "  %s  %s  %s  %s\n",
		count("1;"+ui.Red, "CRIT", a.Counts[engine.SeverityCritical]),
		count(ui.Red, "HIGH", a.Counts[engine.SeverityHigh]),
		count(ui.Amber, "MED", a.Counts[engine.SeverityMedium]),
		count(ui.Muted, "LOW", a.Counts[engine.SeverityLow]))
	if d := DiffLine(res); d != "" {
		fmt.Fprintln(&b, "  "+d)
	}
	for _, warn := range res.Warnings {
		fmt.Fprintln(&b, p(ui.Amber, "warning: "+codeframe.Clean(warn)))
	}
	b.WriteByte('\n')

	var shown []engine.Finding
	hidden := 0
	for _, f := range res.Findings {
		if f.Tier == finding.TierReview && !o.ShowReview {
			hidden++
			continue
		}
		shown = append(shown, f)
	}
	key := func(f engine.Finding) string { return f.RuleID + "\x00" + f.File }
	repeats := map[string][]string{}
	for _, f := range shown {
		repeats[key(f)] = append(repeats[key(f)], fmt.Sprint(f.Line))
	}
	src := sources(res)
	done := map[string]bool{}
	inFrame := true // the header block already ends with a blank line
	for _, f := range shown {
		k := key(f)
		if done[k] && !o.Verbose {
			continue
		}
		done[k] = true
		opts := codeframe.Options{Color: o.Color, Width: o.Width, Context: contextLines(o), Compact: !o.Verbose}
		// Lower severities stay on one line so the serious frames stand out.
		if !o.Verbose && f.Severity.Rank() < engine.SeverityHigh.Rank() {
			extra := ""
			if n := len(repeats[k]); n > 1 {
				extra = fmt.Sprintf("(+%d more)", n-1)
			}
			fmt.Fprintln(&b, codeframe.Header(f, src, opts, extra))
			inFrame = false
			continue
		}
		if !inFrame {
			b.WriteByte('\n')
			inFrame = true
		}
		b.WriteString(codeframe.Render(f, src, opts))
		if lines := repeats[k]; len(lines) > 1 && !o.Verbose {
			fmt.Fprintf(&b, "  also: same rule at line %s (--verbose to expand)\n", strings.Join(lines[1:], ", "))
		}
		b.WriteByte('\n')
	}
	if len(shown) == 0 {
		fmt.Fprintln(&b, p(ui.Green, "no findings to show"))
	}
	if hidden > 0 {
		fmt.Fprintf(&b, "%d review-tier findings hidden (--show-review)\n", hidden)
	}
	if len(shown) > 0 {
		fmt.Fprintln(&b, "\n"+p(ui.Muted, "next: ")+p(ui.Accent, "scanbase fix")+p(ui.Muted, " (preview safe fixes)  |  ")+p(ui.Accent, "scanbase explain <rule>"))
	}
	_, err := io.WriteString(w, noDash.Replace(b.String()))
	return err
}

func writeGitHub(w io.Writer, res engine.ScanResult) error {
	data := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	prop := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
	for _, f := range clean(res.Findings) {
		if f.Tier == finding.TierSuppressed || f.Tier == finding.TierReview {
			continue
		}
		level := sarifLevel(f.Severity)
		if level == "note" {
			level = "notice"
		}
		if _, err := fmt.Fprintf(w, "::%s file=%s,line=%d,col=%d,title=%s::%s\n", level, prop.Replace(repoPath(res, f.File)),
			max(1, f.Line), max(1, f.Column), prop.Replace(f.RuleID), data.Replace(noDash.Replace(codeframe.Redact(f.Title)))); err != nil {
			return err
		}
	}
	return nil
}

func paint(color bool, code, s string) string {
	if !color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func contextLines(o Options) int {
	if o.Verbose {
		return 2
	}
	return 1
}
