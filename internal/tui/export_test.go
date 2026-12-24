package tui

import (
	"bytes"
	"os"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/report"
	"github.com/aditya-c7/scanbase/internal/surface"
)

func TestExportKeepsWholeResult(t *testing.T) {
	old, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	res := engine.ScanResult{Root: ".", Files: 7, Surface: surface.Report{Entries: []surface.Entry{{Kind: "http", File: "a.go", Line: 1}}},
		Findings: []engine.Finding{{RuleID: "go.sqli", Severity: engine.SeverityHigh, File: "a.go", Line: 1}, {RuleID: "combo.x", Severity: engine.SeverityLow, File: "a.go", Line: 2}}}
	m := NewResult(res)
	for _, k := range []string{"5", "E", "e"} {
		next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)})
		m = next.(Model)
	}
	for _, format := range []string{"json", "sarif"} {
		got, err := os.ReadFile("scanbase-report." + format)
		if err != nil {
			t.Fatal(err)
		}
		var want bytes.Buffer
		if err := report.Write(&want, format, res, false); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("%s export differs from CLI:\n%s", format, got)
		}
	}
}
