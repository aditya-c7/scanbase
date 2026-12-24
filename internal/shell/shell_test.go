package shell

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

const vuln = `package main

import "crypto/tls"

var cfg = &tls.Config{InsecureSkipVerify: true}
`

func send(m Model, keys ...string) Model {
	special := map[string]tea.KeyType{"enter": tea.KeyEnter, "down": tea.KeyDown, "up": tea.KeyUp, "tab": tea.KeyTab, "esc": tea.KeyEsc, " ": tea.KeySpace}
	for _, k := range keys {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		if t, ok := special[k]; ok {
			msg = tea.KeyMsg{Type: t}
			if k == " " {
				msg.Runes = []rune(" ")
			}
		}
		next, _ := m.Update(msg)
		m = next.(Model)
	}
	return m
}

func typed(m Model, s string) Model {
	for _, r := range s {
		m = send(m, string(r))
	}
	return m
}

func finish(m Model) Model {
	next, _ := m.Update(m.scanCmd()())
	return next.(Model)
}

func command(t *testing.T, m Model, line string) Model {
	t.Helper()
	next, _ := m.run(line)
	out := next.(Model)
	if out.scanning {
		out = finish(out)
	}
	if strings.Contains(out.last, "is available on") {
		t.Fatalf("stub output: %s", out.last)
	}
	return out
}

func start(t *testing.T) (Model, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(vuln), 0o644); err != nil {
		t.Fatal(err)
	}
	m := newModel(dir)
	m.noColor = true
	m.beginScan()
	if !strings.Contains(m.View(), "files/s") {
		t.Fatalf("no live progress: %s", m.View())
	}
	m = finish(m)
	if len(m.visible()) == 0 {
		t.Fatalf("no findings: %s", m.last)
	}
	return m, dir
}

func TestMenuNavigationAndTyping(t *testing.T) {
	m := newModel(t.TempDir())
	m = typed(m, "/fi")
	if len(m.menu) != 2 {
		t.Fatalf("menu=%v", m.menu)
	}
	cursor := m.cursor
	m = send(m, "down")
	if m.menuIdx != 1 || m.cursor != cursor {
		t.Fatalf("menuIdx=%d cursor=%d", m.menuIdx, m.cursor)
	}
	m = send(m, "tab")
	if m.input.Value() != "/fix " || m.menu != nil {
		t.Fatalf("value=%q menu=%v", m.input.Value(), m.menu)
	}
	m.input.SetValue("")
	m = typed(m, "jko")
	if m.input.Value() != "jko" {
		t.Fatalf("letters eaten: %q", m.input.Value())
	}
	m = send(typed(send(m, "esc"), "/he"), "esc")
	if m.menu != nil {
		t.Fatal("esc did not close menu")
	}
}

func TestSlashCommandsAreReal(t *testing.T) {
	m, dir := start(t)
	before, _ := os.ReadFile(filepath.Join(dir, "main.go"))
	m = command(t, m, "/explain 1")
	if !strings.Contains(m.last, "-->") || !strings.Contains(m.last, "^") {
		t.Fatal(m.last)
	}
	m = command(t, m, "/explain go.sqli")
	if !strings.Contains(m.last, "How to fix") {
		t.Fatal(m.last)
	}
	m = command(t, m, "/fix")
	now, _ := os.ReadFile(filepath.Join(dir, "main.go"))
	if !strings.Contains(m.last, "+var cfg = &tls.Config{InsecureSkipVerify: false}") || string(now) != string(before) {
		t.Fatal(m.last)
	}
	out := filepath.Join(t.TempDir(), "r.sarif")
	m = command(t, m, "/export sarif "+out)
	if data, err := os.ReadFile(out); err != nil || !strings.Contains(string(data), "primaryLocationLineHash") {
		t.Fatal(m.last, err)
	}
	m = command(t, m, "/baseline create")
	m = command(t, m, "/baseline compare")
	if !strings.Contains(m.last, "new 0") {
		t.Fatal(m.last)
	}
	m = command(t, m, "/baseline off")
	m = command(t, m, "/suppress 1 local test server")
	// The command queues a rescan inside a sequence; run it directly.
	m = finish(m)
	data, _ := os.ReadFile(filepath.Join(dir, "main.go"))
	if !strings.Contains(string(data), "// scanbase-ignore go.tls-skip-verify -- local test server") {
		t.Fatalf("%s\n%s", data, m.last)
	}
	m = command(t, m, "/show suppressed")
	if !strings.Contains(m.last, "go.tls-skip-verify") {
		t.Fatal(m.last)
	}
	m = command(t, m, "/nope")
	if !strings.Contains(m.last, "unknown command") {
		t.Fatal(m.last)
	}
}

func TestFixApplyAndDiff(t *testing.T) {
	m, dir := start(t)
	m = command(t, m, "/fix apply 1")
	data, _ := os.ReadFile(filepath.Join(dir, "main.go"))
	if !strings.Contains(string(data), "InsecureSkipVerify: false") {
		t.Fatal(m.last)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "main.go"}, {"-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "i"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	m = command(t, m, "/diff HEAD")
	if !strings.Contains(m.last, "diff vs HEAD") {
		t.Fatal(m.last)
	}
}
