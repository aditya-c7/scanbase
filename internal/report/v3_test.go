package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/engine"
)

func v3Sample() engine.ScanResult {
	raw := "AKIA" + "ABCDEFGHIJKLMNOP"
	f := engine.Finding{
		RuleID: "go.sqli", Title: "SQL injection \u2014 query", Severity: engine.SeverityHigh, Confidence: engine.ConfidenceHigh,
		Tier: "confirmed", CWE: "CWE-89", OWASP: "A05:2025", File: "a.go", Line: 2, Column: 2, Snippet: "db.Query(q) <script>",
		Trace: []engine.TraceStep{{File: "a.go", Line: 1, Kind: engine.TraceSource, Message: "input"}, {File: "a.go", Line: 2, Kind: engine.TraceSink, Message: "sink"}},
	}
	g := f
	g.Line, g.Trace = 3, nil
	sec := engine.Finding{RuleID: "secret.aws-akia", Category: "secret", Title: "AWS key", Severity: engine.SeverityCritical, File: "a.go", Line: 4, Snippet: "k = [redacted]"}
	combo := engine.Finding{RuleID: "combo.exposed-secret", Category: "toxic-combination", Title: "Exposed secret", Severity: engine.SeverityCritical, File: "a.go", Line: 4}
	fs := []engine.Finding{f, g, sec, combo}
	engine.AssignFingerprints(fs)
	return engine.ScanResult{Root: "/nonexistent", Findings: fs, Files: 1, Sources: map[string][]string{
		"a.go": {"q := input()", "\tdb.Query(q) <script>", "\tdb.Query(q) <script>", "k = \"" + raw + "\""},
	}}
}

func render(t *testing.T, format string, res engine.ScanResult) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteOptions(&buf, format, res, Options{ShowReview: true}); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestSARIFGitHubFields(t *testing.T) {
	res := v3Sample()
	res.RepoPrefix = "svc/"
	out := render(t, "sarif", res)
	if err := ValidSARIF([]byte(out)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"primaryLocationLineHash"`, `"external/cwe/cwe-089"`, `"security"`, `"security-severity": "8.0"`, `"ruleIndex"`, `"codeFlows"`, `"startColumn": 2`, `"uri": "svc/a.go"`, ":1\"", ":2\""} {
		if !strings.Contains(out, want) {
			t.Fatalf("sarif missing %s\n%s", want, out)
		}
	}
	shifted := v3Sample()
	for i := range shifted.Findings {
		shifted.Findings[i].Line += 10
	}
	a, b := occurrences(res.Findings), occurrences(shifted.Findings)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("hash moved with lines: %s %s", a[i], b[i])
		}
	}
	var empty struct {
		Runs []struct{ Results []any }
	}
	if err := json.Unmarshal([]byte(render(t, "sarif", engine.ScanResult{})), &empty); err != nil || empty.Runs[0].Results == nil {
		t.Fatalf("results must be [] when empty: %v", err)
	}
}

func TestAllFormatsNoDashNoSecrets(t *testing.T) {
	for _, format := range []string{"text", "json", "sarif", "md", "html", "github"} {
		out := render(t, format, v3Sample())
		if strings.Contains(out, "AKIAABCDEF") {
			t.Fatalf("%s leaked secret", format)
		}
		if format != "json" && strings.ContainsAny(out, "\u2014\u2013") {
			t.Fatalf("%s has a long dash", format)
		}
	}
}

func TestHTMLSelfContainedAndFilterable(t *testing.T) {
	out := render(t, "html", v3Sample())
	for _, want := range []string{`id="f-sev"`, `id="f-tier"`, `id="f-engine"`, `id="f-q"`, `class="finding"`, "@media print", "Executive summary", "Attack Surface", "Toxic combinations", "combo.exposed-secret", "Methodology and limitations", "&lt;script&gt;"} {
		if !strings.Contains(out, want) {
			t.Fatalf("html missing %q", want)
		}
	}
	for _, bad := range []string{"<script src", "<link", "<img", "@import", "db.Query(q) <script>"} {
		if strings.Contains(out, bad) {
			t.Fatalf("html contains %q", bad)
		}
	}
}

func TestTextGroupsAndHidesReview(t *testing.T) {
	res := v3Sample()
	out := render(t, "text", res)
	if !strings.Contains(out, "same rule at line 3") || !strings.Contains(out, "a.go:") || !strings.Contains(out, "^") {
		t.Fatal(out)
	}
	res.Findings[0].Tier, res.Findings[1].Tier = "review", "review"
	var buf bytes.Buffer
	if err := WriteOptions(&buf, "text", res, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "2 review-tier findings hidden") {
		t.Fatal(buf.String())
	}
}
