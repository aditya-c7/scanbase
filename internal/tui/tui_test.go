package tui

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aditya-c7/faultline/internal/engine"
)

func TestNavigationAndFilter(t *testing.T) {
	fs := []engine.Finding{
		{RuleID: "a", Title: "alpha", Severity: engine.SeverityLow, Category: engine.CatSecret, File: "a.go", Line: 1},
		{RuleID: "b", Title: "bravo", Severity: engine.SeverityHigh, Category: engine.CatSQLi, File: "b.go", Line: 2},
		{RuleID: "c", Title: "charlie", Severity: engine.SeverityCritical, Category: engine.CatCMDi, File: "c.go", Line: 3},
	}
	m := New(".", fs)
	if len(m.filtered) != 3 {
		t.Fatalf("filtered=%d", len(m.filtered))
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = next.(Model)
	if m.cursor != 1 {
		t.Fatalf("cursor=%d", m.cursor)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'4'}})
	m = next.(Model)
	if len(m.filtered) != 2 {
		t.Fatalf("high+ filter got %d", len(m.filtered))
	}
	m.search = "charlie"
	m.applyFilter()
	if len(m.filtered) != 1 || m.filtered[0].RuleID != "c" {
		t.Fatalf("search %#v", m.filtered)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	m = next.(Model)
	if len(m.filtered) != 3 {
		t.Fatalf("clear filter %d", len(m.filtered))
	}
}
