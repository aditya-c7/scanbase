package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/finding"
)

func TestReportsShowDependencyMetadata(t *testing.T) {
	epss := 0.5
	res := engine.ScanResult{Root: t.TempDir(), Findings: []engine.Finding{{
		RuleID: "osv.GHSA-test", Title: "vulnerable package \u2014 test", Severity: engine.SeverityHigh,
		Category: finding.CatDependency, File: "package-lock.json", Line: 1,
		CVSS: 8.1, EPSS: &epss, KEV: true, DepPath: []string{"app", "lib"},
		Flow: &finding.FlowEvidence{Analysis: "taint", SourceTrust: "remote"},
	}}}
	for _, format := range []string{"sarif", "html", "md"} {
		var b bytes.Buffer
		if err := WriteOptions(&b, format, res, Options{}); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		for _, want := range []string{"EPSS 50.00%", "CISA KEV", "remote input"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q", format, want)
			}
		}
		if strings.Contains(out, "\u2014") {
			t.Errorf("%s: contains an em dash", format)
		}
	}
}
