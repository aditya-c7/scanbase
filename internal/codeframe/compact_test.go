package codeframe

import (
	"regexp"
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"

	"github.com/aditya-c7/scanbase/internal/finding"
)

func TestCompactIsShort(t *testing.T) {
	src := mem{"a.go": {
		"func h(db *sql.DB, r *http.Request) {",
		"\tid := r.URL.Query().Get(\"id\")",
		"\tq := \"SELECT \" + id",
		"\tdb.Query(q)",
		"}",
	}}
	f := finding.Finding{RuleID: "go.sqli", Title: "SQL injection", Severity: finding.SeverityHigh, Tier: finding.TierConfirmed,
		File: "a.go", Line: 4, Column: 2, CWE: "CWE-89", Trace: []finding.TraceStep{
			{File: "a.go", Line: 2, Column: 8, Kind: finding.TraceSource},
			{File: "a.go", Line: 3, Column: 2, Kind: finding.TracePropagation, Message: "tainted value assigned to q"},
			{File: "a.go", Line: 4, Column: 2, Kind: finding.TraceSink},
		}}
	out := Render(f, src, Options{Compact: true, Width: 100})
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if lines[0] != "HIGH  go.sqli  SQL injection  a.go:4:2" {
		t.Fatalf("header %q", lines[0])
	}
	code := 0
	for _, l := range lines {
		if regexp.MustCompile(`^\s+\d+ \| `).MatchString(l) {
			code++
		}
		if runewidth.StringWidth(l) > 100 {
			t.Fatalf("overflow %q", l)
		}
	}
	// The closing brace after the sink is dropped.
	if code != 2 || len(lines) > 8 {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if !strings.Contains(out, "flow: r.URL.Query().Get() (L2) -> q (L3) -> db.Query() (L4)") || !strings.Contains(out, "fix: ") {
		t.Fatal(out)
	}
	for _, bad := range []string{"= why", "CWE-89", "[1] source"} {
		if strings.Contains(out, bad) {
			t.Fatalf("verbose detail %q\n%s", bad, out)
		}
	}
	if full := Render(f, src, Options{}); !strings.Contains(full, "[1] source") || !strings.Contains(full, "CWE-89") {
		t.Fatal(full)
	}
}

func TestHeaderKeepsLocationAndTitle(t *testing.T) {
	f := finding.Finding{RuleID: "combo.unauth-injection", Title: "Unauthenticated public route reaches an injection sink",
		Severity: finding.SeverityCritical, File: "js/app.js", Line: 10, Column: 3}
	got := Header(f, nil, Options{Width: 100}, "")
	if !strings.Contains(got, f.Title) || !strings.Contains(got, "\n  js/app.js:10:3") {
		t.Fatalf("%q", got)
	}
}

func TestSentence(t *testing.T) {
	for in, want := range map[string]string{
		"One thing. Two things.":        "One thing.",
		"Use v1.2 of it":                "Use v1.2 of it",
		"Check inputs, e.g. Names here": "Check inputs, e.g. Names here",
	} {
		if got := Sentence(in); got != want {
			t.Errorf("%q = %q", in, got)
		}
	}
}
