package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aditya-c7/faultline/internal/engine"
)

func sample() engine.ScanResult {
	return engine.ScanResult{
		Root: ".",
		Findings: []engine.Finding{{
			RuleID: "go.sqli", Title: "sqli", Description: "bad", Severity: engine.SeverityCritical,
			Category: engine.CatSQLi, File: "a.go", Line: 3, CWE: "CWE-89", Fingerprint: "abc",
			Trace: []engine.TraceStep{{File: "a.go", Line: 2, Kind: engine.TraceSource, Message: "src"}},
		}},
	}
}

func TestJSONAndMD(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, "json", sample(), false); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := Write(&buf, "md", sample(), false); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	for _, want := range []string{"faultline pre-audit report", "Security Grade:", "Fix First", "OWASP Top 10 (2025)", "A05:2025-Injection", "CWE-89", "Attack Surface & Trust Boundaries", "Standards Coverage Matrix"} {
		if !strings.Contains(md, want) {
			t.Fatalf("md missing %q\n%s", want, md)
		}
	}
}

func TestHTMLExecutiveReport(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, "html", sample(), false); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	for _, want := range []string{"<!DOCTYPE html>", "Security Grade", "Fix First", "OWASP Top 10 (2025)", "Injection", "Attack Surface", "Standards Coverage Matrix"} {
		if !strings.Contains(html, want) {
			t.Fatalf("html missing %q", want)
		}
	}
}

func TestGradeCleanAndCritical(t *testing.T) {
	clean := BuildAudit(engine.ScanResult{})
	if clean.Grade != "A" || clean.Risk != 0 {
		t.Fatalf("clean grade=%s risk=%d", clean.Grade, clean.Risk)
	}
	bad := BuildAudit(sample())
	if bad.Grade == "A" || bad.Grade == "B" {
		t.Fatalf("critical finding should not grade A/B, got %s", bad.Grade)
	}
	if len(bad.Roadmap) == 0 || bad.Roadmap[0].Wave != "Fix First" {
		t.Fatalf("roadmap=%#v", bad.Roadmap)
	}
	foundInj := false
	for _, d := range bad.Domains {
		if d.Domain == DomainInjection && d.Findings == 1 {
			foundInj = true
		}
	}
	if !foundInj {
		t.Fatalf("domains=%#v", bad.Domains)
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, "sarif", sample(), false); err != nil {
		t.Fatal(err)
	}
	if err := ValidSARIF(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"version": "2.1.0"`) {
		t.Fatal(buf.String())
	}
}
