package tui

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/fix"
	"github.com/aditya-c7/scanbase/internal/report"
)

type pane int

const (
	paneList pane = iota
	paneDetail
)

// Model is the interactive findings browser.
type Model struct {
	root      string
	all       []engine.Finding
	filtered  []engine.Finding
	cursor    int
	offset    int
	width     int
	height    int
	filter    string
	search    string
	searching bool
	sevMin    engine.Severity
	category  engine.Category
	pane      pane
	help      bool
	toast     string
	vp        viewport.Model
	ready     bool
	res       engine.ScanResult
	tier      finding.Tier
	preview   *fix.Plan
}

// New builds a TUI model.
func New(root string, findings []engine.Finding) Model {
	return NewResult(engine.ScanResult{Root: root, Findings: findings})
}

// NewResult builds a TUI model that keeps the whole scan result for export.
func NewResult(res engine.ScanResult) Model {
	m := Model{root: res.Root, res: res, all: res.Findings, width: 100, height: 30}
	m.applyFilter()
	return m
}

func (m Model) Init() tea.Cmd { return nil }

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.ready = true
		m.vp = viewport.New(max(20, m.width/2-4), max(8, m.height-8))
		m.refreshDetail()
		return m, nil
	case tea.KeyMsg:
		if m.preview != nil {
			if msg.String() == "y" {
				m.applyPreview()
			} else {
				m.toast = "fix not applied"
			}
			m.preview = nil
			m.refreshDetail()
			return m, nil
		}
		if m.help {
			m.help = false
			return m, nil
		}
		if m.searching {
			switch msg.String() {
			case "enter", "esc":
				m.searching = false
			case "backspace":
				if len(m.search) > 0 {
					m.search = m.search[:len(m.search)-1]
				}
				m.applyFilter()
			default:
				if len(msg.String()) == 1 {
					m.search += msg.String()
					m.applyFilter()
				}
			}
			return m, nil
		}
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "?":
			m.help = true
		case "/":
			m.searching = true
		case "j", "down":
			if m.cursor < len(m.filtered)-1 {
				m.cursor++
				m.refreshDetail()
			}
		case "k", "up":
			if m.cursor > 0 {
				m.cursor--
				m.refreshDetail()
			}
		case "g":
			m.cursor = 0
			m.refreshDetail()
		case "G":
			if len(m.filtered) > 0 {
				m.cursor = len(m.filtered) - 1
			}
			m.refreshDetail()
		case "tab":
			if m.pane == paneList {
				m.pane = paneDetail
			} else {
				m.pane = paneList
			}
		case "1":
			m.sevMin = ""
			m.applyFilter()
		case "2":
			m.sevMin = engine.SeverityLow
			m.applyFilter()
		case "3":
			m.sevMin = engine.SeverityMedium
			m.applyFilter()
		case "4":
			m.sevMin = engine.SeverityHigh
			m.applyFilter()
		case "5":
			m.sevMin = engine.SeverityCritical
			m.applyFilter()
		case "c":
			m.cycleCategory()
		case "e":
			m.export("sarif")
		case "E":
			m.export("json")
		case "f":
			m.search = ""
			m.category = ""
			m.sevMin = ""
			m.tier = ""
			m.applyFilter()
		case "t":
			next := map[finding.Tier]finding.Tier{"": finding.TierConfirmed, finding.TierConfirmed: finding.TierLikely, finding.TierLikely: finding.TierReview}
			m.tier = next[m.tier]
			m.applyFilter()
		case "p":
			m.previewFix()
		case "J", "pgdown":
			m.vp.LineDown(5)
		case "K", "pgup":
			m.vp.LineUp(5)
		}
	}
	return m, nil
}

func (m *Model) cycleCategory() {
	cats := []engine.Category{"", engine.CatSQLi, engine.CatCMDi, engine.CatPath, engine.CatSSRF, engine.CatXSS, engine.CatSecret, engine.CatCrypto, engine.CatLeak, engine.CatDoS, engine.CatPolyglot, engine.CatDocker, engine.CatK8s, engine.CatDependency}
	idx := 0
	for i, c := range cats {
		if c == m.category {
			idx = i
			break
		}
	}
	m.category = cats[(idx+1)%len(cats)]
	m.applyFilter()
}

func (m *Model) applyFilter() {
	q := strings.ToLower(m.search)
	out := make([]engine.Finding, 0, len(m.all))
	for _, f := range m.all {
		if m.sevMin != "" && f.Severity.Rank() < m.sevMin.Rank() {
			continue
		}
		if m.category != "" && f.Category != m.category {
			continue
		}
		if m.tier != "" && f.Tier != m.tier {
			continue
		}
		if q != "" {
			blob := strings.ToLower(f.Title + " " + f.File + " " + f.RuleID + " " + string(f.Category) + " " + f.Snippet)
			if !strings.Contains(blob, q) {
				continue
			}
		}
		out = append(out, f)
	}
	m.filtered = out
	if m.cursor >= len(m.filtered) {
		m.cursor = max(0, len(m.filtered)-1)
	}
	m.refreshDetail()
}

func (m *Model) selected() *engine.Finding {
	if m.cursor < 0 || m.cursor >= len(m.filtered) {
		return nil
	}
	return &m.filtered[m.cursor]
}

func (m *Model) refreshDetail() {
	f := m.selected()
	if f == nil {
		m.vp.SetContent("no finding selected")
		return
	}
	m.vp.SetContent(m.renderDetail(*f))
	m.vp.GotoTop()
}

func (m Model) renderDetail(f engine.Finding) string {
	src := codeframe.NewFiles(m.res.Root, m.res.Sources, m.all)
	return codeframe.Render(f, src, codeframe.Options{Color: os.Getenv("NO_COLOR") == "", Width: max(40, m.vp.Width)})
}

func (m *Model) previewFix() {
	f := m.selected()
	if f == nil {
		return
	}
	if m.res.Diff != nil && m.res.Diff.Staged {
		m.toast = "staged scans read the index; fix from a normal scan"
		return
	}
	plan, err := fix.Build(m.root, []engine.Finding{*f}, fix.Options{Files: []string{f.File}, Fingerprint: f.Fingerprint})
	if err != nil {
		m.toast = err.Error()
		return
	}
	m.vp.SetContent(plan.Render(1))
	m.vp.GotoTop()
	if plan.Patches() > 0 {
		m.preview = plan
		m.toast = "press y to apply this safe fix, any other key to cancel"
		return
	}
	m.toast = "no safe automatic fix for this finding"
}

func (m *Model) applyPreview() {
	done, skipped, err := m.preview.Apply(m.root, true)
	switch {
	case err != nil:
		m.toast = err.Error()
	case len(done) == 0:
		m.toast = "not applied: " + strings.Join(skipped, "; ")
	default:
		m.toast = "applied to " + strings.Join(done, ", ") + " (rescan to verify)"
	}
}

func (m *Model) export(format string) {
	name := "scanbase-report." + format
	f, err := os.Create(name)
	if err != nil {
		m.toast = err.Error()
		return
	}
	// The export is the whole scan, not the filtered view, so it matches the CLI.
	err = report.Write(f, format, m.res, false)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		m.toast = err.Error()
		return
	}
	m.toast = "exported " + name
}

func (m Model) View() string {
	if m.help {
		return helpView(m.width, m.height)
	}
	header := headerStyle.Render(fmt.Sprintf(" scanbase  %s  risk %d/100  %d findings ", m.root, engine.RiskScore(engine.GradeFindings(m.all)), len(m.filtered)))
	counts := engine.Counts(m.filtered)
	sum := fmt.Sprintf(" CRIT %d   HIGH %d   MED %d   LOW %d    filter sev>=%s  cat=%s  /%s",
		counts[engine.SeverityCritical], counts[engine.SeverityHigh], counts[engine.SeverityMedium], counts[engine.SeverityLow],
		empty(string(m.sevMin), "all"), empty(string(m.category), "all"), m.search)
	leftW := m.width / 2
	if leftW < 30 {
		leftW = 30
	}
	rightW := m.width - leftW - 3
	if rightW < 20 {
		rightW = 20
	}
	list := m.renderList(leftW, m.height-7)
	detail := detailStyle.Width(rightW).Height(m.height - 7).Render(m.vp.View())
	body := lipgloss.JoinHorizontal(lipgloss.Top, list, detail)
	footer := footerStyle.Render(" j/k move  / search  1-5 severity  t tier  c category  p fix  J/K scroll  e SARIF  E JSON  ? help  q quit ")
	if m.toast != "" {
		footer = toastStyle.Render(" " + m.toast + " ")
	}
	if m.searching {
		footer = toastStyle.Render(" search: " + m.search + "█ ")
	}
	return header + "\n" + sumStyle.Render(sum) + "\n" + body + "\n" + footer
}

func (m Model) renderList(width, height int) string {
	var b strings.Builder
	visible := height - 1
	if visible < 1 {
		visible = 1
	}
	start := 0
	if m.cursor >= visible {
		start = m.cursor - visible + 1
	}
	end := start + visible
	if end > len(m.filtered) {
		end = len(m.filtered)
	}
	if len(m.filtered) == 0 {
		return listStyle.Width(width).Height(height).Render("no findings match")
	}
	for i := start; i < end; i++ {
		f := m.filtered[i]
		line := fmt.Sprintf("%-4s %-22s %s:%d", strings.ToUpper(string(f.Severity)[:1])+strings.ToUpper(string(f.Severity)[1:2]), trunc(f.RuleID, 22), trunc(f.File, width-36), f.Line)
		if i == m.cursor {
			line = selectedStyle.Render(line)
		} else {
			line = sevStyle(f.Severity).Render(line)
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return listStyle.Width(width).Height(height).Render(b.String())
}

func helpView(w, h int) string {
	s := `
  scanbase tui

  j/k, arrows   move
  g / G         first / last
  /             search
  1             all severities
  2-5           min severity low..critical
  c             cycle category
  t             cycle tier
  p, then y     preview and apply a safe fix
  J / K         scroll detail
  f             clear filters
  tab           switch pane
  e / E         export SARIF / JSON
  ?             help
  q             quit
`
	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, helpStyle.Render(s))
}

func empty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func trunc(s string, n int) string {
	return runewidth.Truncate(codeframe.Clean(s), max(4, n), "…")
}

// Run starts the interactive program.
func Run(res engine.ScanResult) error {
	p := tea.NewProgram(NewResult(res), tea.WithAltScreen())
	_, err := p.Run()
	return err
}

var (
	headerStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(lipgloss.Color("25")).Padding(0, 1)
	sumStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("252"))
	listStyle     = lipgloss.NewStyle().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color("238"))
	detailStyle   = lipgloss.NewStyle().Border(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color("238")).Padding(0, 1)
	selectedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("16")).Background(lipgloss.Color("69")).Bold(true)
	footerStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	toastStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("16")).Background(lipgloss.Color("114"))
	helpStyle     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).Padding(1, 2).BorderForeground(lipgloss.Color("69"))
)

func sevStyle(s engine.Severity) lipgloss.Style {
	switch s {
	case engine.SeverityCritical:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	case engine.SeverityHigh:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	case engine.SeverityMedium:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("221"))
	default:
		return lipgloss.NewStyle().Foreground(lipgloss.Color("247"))
	}
}
