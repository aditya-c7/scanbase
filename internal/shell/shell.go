// Package shell is the inline, slash-command terminal interface.
package shell

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/report"
	"github.com/aditya-c7/scanbase/internal/ui"
)

type scanDone struct {
	seq int
	res engine.ScanResult
	err error
}

type tick struct{ seq int }

// Model is the interactive shell. Finished output goes to the terminal
// scrollback; only the list, menu, progress and prompt are redrawn.
type Model struct {
	root       string
	res        engine.ScanResult
	input      textinput.Model
	status     string
	last       string // most recent block printed to scrollback
	cursor     int
	showReview bool
	showSupp   bool
	filter     string
	menu       []string
	menuIdx    int
	width      int
	height     int
	quitting   bool
	noColor    bool

	diffRef  string
	staged   bool
	baseline string // "" follows config, "off" disables
	scanning bool
	seq      int
	live     *engine.Progress
	started  time.Time
}

func newModel(root string) Model {
	ti := textinput.New()
	ti.Placeholder = "/help"
	if os.Getenv("NO_COLOR") == "" {
		ti.PromptStyle = ti.PromptStyle.Foreground(lipgloss.Color("69"))
	}
	ti.Prompt = "> "
	ti.Focus()
	ti.CharLimit = 240
	ti.Width = 72
	return Model{root: root, input: ti, status: "starting", noColor: os.Getenv("NO_COLOR") != "", width: 100, height: 30}
}

// Run launches the shell for root.
func Run(root string) error {
	m := newModel(root)
	m.beginScan()
	fmt.Println(ui.Welcome{Version: report.Version, Color: !m.noColor, Width: ui.Width(os.Stdout), Shell: true}.Render())
	_, err := tea.NewProgram(m).Run()
	return err
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(textinput.Blink, m.scanCmd(), m.tickCmd())
}

// beginScan resets live progress for a new scan.
func (m *Model) beginScan() {
	m.seq++
	m.scanning = true
	m.live = &engine.Progress{}
	m.started = time.Now()
	m.status = "scanning " + m.root
}

func (m *Model) rescan() tea.Cmd {
	m.beginScan()
	return tea.Batch(m.scanCmd(), m.tickCmd())
}

func (m Model) scanOptions() (engine.ScanOptions, error) {
	cfg, err := engine.LoadConfig(m.root)
	if err != nil {
		return engine.ScanOptions{}, err
	}
	o := engine.ScanOptions{Root: m.root, GitHistoryDepth: -1, DiffRef: m.diffRef, Staged: m.staged, Live: m.live, ShowSuppressed: true}
	cfg.Apply(&o)
	switch m.baseline {
	case "":
	case "off":
		o.Baseline = ""
	default:
		o.Baseline = m.baseline
	}
	return o, nil
}

func (m Model) scanCmd() tea.Cmd {
	seq := m.seq
	opts, err := m.scanOptions()
	return func() tea.Msg {
		if err != nil {
			return scanDone{seq: seq, err: err}
		}
		res, err := engine.Scan(opts)
		return scanDone{seq: seq, res: res, err: err}
	}
}

func (m Model) tickCmd() tea.Cmd {
	seq := m.seq
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return tick{seq} })
}

// print sends a finished block to scrollback.
func (m *Model) print(s string) tea.Cmd {
	m.last = strings.TrimRight(s, "\n")
	return tea.Println(m.last)
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.input.Width = max(20, msg.Width-4)
		return m, nil
	case tick:
		if m.scanning && msg.seq == m.seq {
			return m, m.tickCmd()
		}
		return m, nil
	case scanDone:
		if msg.seq != m.seq {
			return m, nil
		}
		m.scanning = false
		if msg.err != nil {
			m.status = "scan failed: " + msg.err.Error()
			return m, m.print(m.status)
		}
		m.res = msg.res
		m.cursor = 0
		m.status = summary(msg.res)
		var b strings.Builder
		b.WriteString(m.status)
		if d := report.DiffLine(msg.res); d != "" {
			b.WriteString("\n" + d)
		}
		for _, w := range msg.res.Warnings {
			b.WriteString("\nwarning: " + codeframe.Clean(w))
		}
		cmd := m.print(b.String())
		m.status = "enter opens the selected finding, /help lists commands"
		return m, cmd
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		case "esc":
			if len(m.menu) > 0 {
				m.menu = nil
			} else {
				m.input.SetValue("")
			}
			return m, nil
		case "tab":
			if len(m.menu) > 0 {
				m.input.SetValue(m.menu[m.menuIdx] + " ")
				m.input.CursorEnd()
				m.menu = nil
			}
			return m, nil
		case "up", "down":
			delta := 1
			if msg.String() == "up" {
				delta = -1
			}
			if n := len(m.menu); n > 0 {
				m.menuIdx = (m.menuIdx + delta + n) % n
			} else {
				m.move(delta)
			}
			return m, nil
		case "enter":
			line := strings.TrimSpace(m.input.Value())
			if len(m.menu) > 0 && !exact(line) {
				line = m.menu[m.menuIdx]
			}
			m.input.SetValue("")
			m.menu = nil
			if line == "" {
				if f, ok := m.at(m.cursor); ok {
					return m, m.print(m.frame(f, true))
				}
				return m, nil
			}
			if !strings.HasPrefix(line, "/") {
				m.status = "commands start with / (try /help)"
				return m, nil
			}
			return m.run(line)
		}
	}
	before := m.input.Value()
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	if v := m.input.Value(); v != before {
		m.menu, m.menuIdx = nil, 0
		if strings.HasPrefix(v, "/") && !strings.Contains(v, " ") {
			m.menu = Complete(v)
		}
	}
	return m, cmd
}

func exact(line string) bool {
	c, ok := Parse(line)
	if !ok {
		return false
	}
	for _, name := range Commands {
		if name == c.Name {
			return true
		}
	}
	return false
}

func (m *Model) move(delta int) {
	n := len(m.visible())
	m.cursor = max(0, min(m.cursor+delta, n-1))
}

func (m Model) visible() []engine.Finding {
	var out []engine.Finding
	q := strings.ToLower(m.filter)
	for _, f := range m.res.Findings {
		if f.Tier == finding.TierSuppressed && !m.showSupp {
			continue
		}
		if f.Tier == finding.TierReview && !m.showReview {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(f.RuleID+" "+string(f.Severity)+" "+string(f.Tier)+" "+f.File+" "+string(f.Reachability)), q) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (m Model) at(i int) (engine.Finding, bool) {
	vis := m.visible()
	if i < 0 || i >= len(vis) {
		return engine.Finding{}, false
	}
	return vis[i], true
}

func (m Model) frame(f engine.Finding, compact bool) string {
	src := codeframe.NewFiles(m.res.Root, m.res.Sources, m.res.Findings)
	return codeframe.Render(f, src, codeframe.Options{Color: !m.noColor, Width: m.width, Compact: compact})
}

func (m Model) row(i int, f engine.Finding) string {
	wide := 22
	for _, v := range m.visible() {
		wide = max(wide, min(30, len(v.RuleID)))
	}
	line := fmt.Sprintf("%3d  %-8s %-*s %s:%d  %s", i+1, f.Severity, wide, f.RuleID, f.File, f.Line, f.Title)
	line = runewidth.Truncate(codeframe.Clean(codeframe.Redact(line)), max(20, m.width-3), "...")
	if word := fmt.Sprintf("%-8s", f.Severity); !m.noColor {
		line = strings.Replace(line, word, ui.Paint(true, codeframe.SeverityColor(f.Severity), word), 1)
	}
	return line
}

func (m Model) rows(fs []engine.Finding) string {
	if len(fs) == 0 {
		return "no findings"
	}
	var b strings.Builder
	for i, f := range fs {
		b.WriteString(m.row(i, f) + "\n")
	}
	return b.String()
}

func (m Model) View() string {
	if m.quitting {
		return ""
	}
	var b strings.Builder
	b.WriteString(ui.Paint(!m.noColor, ui.Muted, runewidth.Truncate(codeframe.Clean(m.status), max(20, m.width-1), "...")) + "\n")
	if m.scanning && m.live != nil {
		secs := time.Since(m.started).Seconds()
		done := m.live.Files.Load()
		fmt.Fprintf(&b, "  %s  %d/%d files  %.0f files/s  findings %d\n", m.live.Engine(), done, m.live.Total.Load(), float64(done)/max(secs, 0.001), m.live.Findings.Load())
	} else if len(m.menu) == 0 {
		vis := m.visible()
		limit := max(3, min(10, m.height-8))
		start := max(0, m.cursor-limit+1)
		for i := start; i < len(vis) && i < start+limit; i++ {
			mark := "  "
			if i == m.cursor {
				mark = ui.Paint(!m.noColor, ui.Accent, "> ")
			}
			b.WriteString(mark + m.row(i, vis[i]) + "\n")
		}
		if hidden := len(m.res.Findings) - len(vis); hidden > 0 {
			fmt.Fprintf(&b, "  %d hidden (/show all, /filter)\n", hidden)
		}
	}
	b.WriteString(m.input.View() + "\n")
	if n := len(m.menu); n > 0 {
		limit := max(3, min(8, m.height-6))
		start := max(0, min(m.menuIdx-limit+1, n-limit))
		for i := start; i < n && i < start+limit; i++ {
			mark := "  "
			if i == m.menuIdx {
				mark = "> "
			}
			b.WriteString(runewidth.Truncate(fmt.Sprintf("%s%-10s %s", mark, m.menu[i], descriptions[m.menu[i]]), max(20, m.width-1), "...") + "\n")
		}
	}
	return b.String()
}

// check is the pass marker, ASCII without color.
func (m Model) check() string {
	if m.noColor {
		return "ok"
	}
	return "✓"
}

func summary(res engine.ScanResult) string { return report.Summary(res) }
