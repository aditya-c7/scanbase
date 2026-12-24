package codeframe

import (
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

type mem map[string][]string

func (m mem) Lines(f string) []string { return m[f] }

func caretColumn(t *testing.T, out, needle string) (int, int) {
	t.Helper()
	var src string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, needle) && src == "" && strings.Contains(l, "|") {
			src = l
			continue
		}
		if src != "" && strings.Contains(l, "^") {
			return strings.Index(src, needle), strings.Index(l, "^")
		}
	}
	t.Fatalf("no caret for %q in\n%s", needle, out)
	return 0, 0
}

func TestRenderCaretAndTabs(t *testing.T) {
	src := mem{"a.go": {"func f() {", "\tdb.Query(\"x\" + q)", "}"}}
	out := Render(finding.Finding{RuleID: "go.sqli", Title: "SQL injection", Severity: finding.SeverityHigh, File: "a.go", Line: 2, Column: 2}, src, Options{})
	for _, want := range []string{"--> a.go:2:2", "= why:", "= fix:", "go.sqli"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q\n%s", want, out)
		}
	}
	a, b := caretColumn(t, out, "db.Query")
	if a != b {
		t.Fatalf("caret %d want %d\n%s", b, a, out)
	}
}

func TestMultibyteAndLongLine(t *testing.T) {
	line := "x := \"日本\" + strings.Repeat(\"a\", 1) + " + strings.Repeat("y", 200) + " + eval(q)"
	src := mem{"a.js": {line}}
	out := Render(finding.Finding{RuleID: "js.eval", File: "a.js", Line: 1, Column: strings.Index(line, "eval") + 1}, src, Options{Width: 60})
	a, b := caretColumn(t, out, "eval")
	if a != b {
		t.Fatalf("caret %d want %d\n%s", b, a, out)
	}
}

func TestTaintFlowAcrossFiles(t *testing.T) {
	src := mem{"h.go": {"q := r.URL.Query().Get(\"n\")", "search(q)"}, "db.go": {"db.Query(q)"}}
	f := finding.Finding{RuleID: "go.sqli", File: "db.go", Line: 1, Trace: []finding.TraceStep{
		{File: "h.go", Line: 1, Kind: finding.TraceSource, Message: "untrusted input"},
		{File: "h.go", Line: 2, Kind: finding.TracePropagation, Message: "passed to search"},
		{File: "db.go", Line: 1, Kind: finding.TraceSink, Message: "reaches sink"},
	}}
	out := Render(f, src, Options{})
	last := -1
	for _, want := range []string{"[1] source", "[2] propagation", "::: db.go", "[3] sink"} {
		i := strings.Index(out, want)
		if i <= last {
			t.Fatalf("order %q\n%s", want, out)
		}
		last = i
	}
}

func TestSecretsNeverPrinted(t *testing.T) {
	raw := "AKIA" + "ABCDEFGHIJKLMNOP"
	src := mem{"c.py": {"a = 1", "key = \"" + raw + "\"", "b = eval(x)"}}
	fs := []finding.Finding{
		{RuleID: "secret.aws-akia", Category: finding.CatSecret, File: "c.py", Line: 2, Snippet: "key = [redacted]"},
		{RuleID: "py.eval", File: "c.py", Line: 3},
	}
	files := NewFiles("", src, fs)
	for _, f := range fs {
		if out := Render(f, files, Options{}); strings.Contains(out, raw) {
			t.Fatalf("leaked\n%s", out)
		}
	}
	if strings.Contains(Redact("password = \"hunter2hunter2\""), "hunter2") {
		t.Fatal("assignment not redacted")
	}
}
