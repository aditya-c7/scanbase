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
		"tool":     "scanbase",
		"version":  Version,
		"root":     res.Root,
		"files":    res.Files,
		"duration": res.Duration.String(),
		"grade":    a.Grade,
		"risk":     a.Risk,
		"counts":   engine.Counts(res.Findings),
		"warnings": res.Warnings,
		"surface":  res.Surface,
		"phases":   res.Phases,
		"findings": clean(res.Findings),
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
	return fmt.Sprintf("grade=%s  confirmed=%d likely=%d review=%d suppressed=%d  files=%d  findings=%d  risk=%d/100  %s",
		a.Grade, t.confirmed, t.likely, t.review, t.suppressed, res.Files, len(res.Findings), a.Risk, res.Duration.Round(time.Millisecond))
}

func writeText(w io.Writer, res engine.ScanResult, o Options) error {
	var b strings.Builder
	p := func(code, s string) string { return paint(o.Color, code, s) }
	a := BuildAudit(res)
	fmt.Fprintln(&b, p("1;36", "scanbase "+Version+"  "+codeframe.Clean(res.Root)))
	fmt.Fprintln(&b, "  "+Summary(res))
	fmt.Fprintf(&b, "  %s  %s  %s  %s\n",
		p("1;35", fmt.Sprintf("CRIT %d", a.Counts[engine.SeverityCritical])),
		p("1;31", fmt.Sprintf("HIGH %d", a.Counts[engine.SeverityHigh])),
		p("1;33", fmt.Sprintf("MED %d", a.Counts[engine.SeverityMedium])),
		p("1;34", fmt.Sprintf("LOW %d", a.Counts[engine.SeverityLow])))
	if d := DiffLine(res); d != "" {
		fmt.Fprintln(&b, "  "+d)
	}
	for _, warn := range res.Warnings {
		fmt.Fprintln(&b, p("33", "warning: "+codeframe.Clean(warn)))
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
	explained := map[string]bool{}
	for _, f := range shown {
		k := key(f)
		if done[k] && !o.Verbose {
			continue
		}
		done[k] = true
		// Lower severities stay on one line so the serious frames stand out.
		if !o.Verbose && f.Severity.Rank() < engine.SeverityHigh.Rank() {
			line := fmt.Sprintf("%s  %s  %s:%d  %s", strings.ToUpper(string(f.Severity)), f.RuleID, f.File, f.Line, codeframe.Redact(f.Title))
			if n := len(repeats[k]); n > 1 {
				line += fmt.Sprintf("  (+%d more)", n-1)
			}
			fmt.Fprintln(&b, codeframe.Clean(line))
			continue
		}
		b.WriteString(codeframe.Render(f, src, codeframe.Options{Color: o.Color, Width: o.Width, Context: contextLines(o), Compact: !o.Verbose, NoWhy: explained[f.RuleID] && !o.Verbose}))
		explained[f.RuleID] = true
		if lines := repeats[k]; len(lines) > 1 && !o.Verbose {
			fmt.Fprintf(&b, "  = also: same rule at line %s (--verbose to expand)\n", strings.Join(lines[1:], ", "))
		}
		b.WriteByte('\n')
	}
	if len(shown) == 0 {
		fmt.Fprintln(&b, p("32", "no findings to show"))
	}
	if hidden > 0 {
		fmt.Fprintf(&b, "%d review-tier findings hidden (--show-review)\n", hidden)
	}
	if len(shown) > 0 {
		fmt.Fprintln(&b, "next: scanbase fix (preview safe fixes)  |  scanbase explain <rule>")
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
