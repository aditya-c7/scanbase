package shell

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/aditya-c7/faultline/internal/engine"
	"github.com/aditya-c7/faultline/internal/finding"
	"github.com/aditya-c7/faultline/internal/report"
)

type scanDone struct {
	res engine.ScanResult
	err error
}

// Model is the interactive Claude Code-style shell.
type Model struct {
	root       string
	res        engine.ScanResult
	input      textinput.Model
	status     string
	phases     []string
	cursor     int
	expanded   bool
	detail     bool
	showReview bool
	showSupp   bool
	filter     string
	menu       []string
	menuIdx    int
	width      int
	height     int
	confirmFix string
	quitting   bool
	noColor    bool
}

// Run launches the shell for root.
func Run(root string) error {
	ti := textinput.New()
	ti.Placeholder = "/help"
	ti.Focus()
	ti.CharLimit = 240
	ti.Width = 72
	m := Model{root: root, input: ti, status: "scanning…", noColor: os.Getenv("NO_COLOR") != ""}
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(textinput.Blink, m.scanCmd(m.root))
}

func (m Model) scanCmd(root string) tea.Cmd {
	return func() tea.Msg {
		res, err := engine.Scan(engine.ScanOptions{Root: root, GitHistoryDepth: -1})
		return scanDone{res: res, err: err}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case scanDone:
		if msg.err != nil {
			m.status = msg.err.Error()
			return m, nil
		}
		m.res = msg.res
		m.phases = msg.res.Phases
		m.status = summary(msg.res)
		m.cursor = 0
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		case "esc":
			m.detail = false
			m.confirmFix = ""
			m.menu = nil
		case "tab":
			if len(m.menu) > 0 {
				m.input.SetValue(m.menu[m.menuIdx] + " ")
				m.input.CursorEnd()
				m.menu = nil
			}
		case "j", "down":
			if m.input.Value() == "" || !strings.HasPrefix(m.input.Value(), "/") {
				m.move(1)
			}
		case "k", "up":
			if m.input.Value() == "" {
				m.move(-1)
			}
		case "o":
			m.expanded = !m.expanded
		case "enter":
			if m.confirmFix != "" {
				m.status = "fix not applied automatically; review the diff and edit the file"
				m.confirmFix = ""
				return m, nil
			}
			if strings.HasPrefix(strings.TrimSpace(m.input.Value()), "/") {
				return m.run(m.input.Value())
			}
			m.detail = true
		}
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	if strings.HasPrefix(m.input.Value(), "/") {
		m.menu = Complete(strings.Fields(m.input.Value() + " ")[0])
		if len(m.menu) == 1 && m.menu[0] == strings.Fields(m.input.Value())[0] {
			// keep menu for tab
		}
	} else {
		m.menu = nil
	}
	return m, cmd
}

func (m *Model) move(delta int) {
	vis := m.visible()
	if len(vis) == 0 {
		return
	}
	m.cursor += delta
	if m.cursor < 0 {
		m.cursor = 0
	}
	if m.cursor >= len(vis) {
		m.cursor = len(vis) - 1
	}
}

func (m Model) visible() []engine.Finding {
	var out []engine.Finding
	for _, f := range m.res.Findings {
		if f.Tier == finding.TierSuppressed && !m.showSupp {
			continue
		}
		if f.Tier == finding.TierReview && !m.expanded && !m.showReview {
			continue
		}
		if m.filter != "" && !strings.Contains(strings.ToLower(f.RuleID+" "+string(f.Severity)+" "+string(f.Tier)+" "+f.File+" "+string(f.Reachability)), strings.ToLower(m.filter)) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (m Model) run(line string) (tea.Model, tea.Cmd) {
	cmd, ok := Parse(line)
	m.input.SetValue("")
	m.menu = nil
	if !ok {
		return m, nil
	}
	switch cmd.Name {
	case "/quit":
		m.quitting = true
		return m, tea.Quit
	case "/help":
		m.status = strings.Join(Commands, "  ")
	case "/scan":
		root := m.root
		if len(cmd.Args) > 0 {
			root = cmd.Args[0]
			m.root = root
		}
		m.status = "scanning " + root
		return m, m.scanCmd(root)
	case "/rescan":
		m.status = "rescanning"
		return m, m.scanCmd(m.root)
	case "/filter":
		m.filter = strings.Join(cmd.Args, " ")
		m.status = "filter " + m.filter
	case "/show":
		if len(cmd.Args) > 0 && cmd.Args[0] == "suppressed" {
			m.showSupp = true
		}
		if len(cmd.Args) > 0 && cmd.Args[0] == "review" {
			m.showReview = true
			m.expanded = true
		}
		m.status = "showing " + strings.Join(cmd.Args, " ")
	case "/surface":
		m.status = fmt.Sprintf("surface entries=%d unauth=%d binds=%d", len(m.res.Surface.Entries), len(m.res.Surface.Unauth), len(m.res.Surface.Binds))
	case "/supply":
		m.filter = "supply"
		m.status = "supply-chain findings"
	case "/deps":
		m.filter = "osv."
		m.status = "dependency findings"
	case "/combos":
		m.filter = "combo."
		m.status = "toxic combinations"
	case "/secrets":
		m.filter = "secret."
		m.status = "secret findings"
	case "/explain":
		m.status = m.explain(cmd.Args)
		m.detail = true
	case "/fix":
		m.status = m.explain(cmd.Args) + "\nconfirm apply? press enter to acknowledge; faultline will not rewrite files without a unique patch"
		m.confirmFix = "pending"
	case "/suppress":
		m.status = "add `faultline-ignore RULE -- reason` on the finding line; rescan to record the suppression"
	case "/report":
		format := "md"
		if len(cmd.Args) > 0 {
			format = cmd.Args[0]
		}
		path := "faultline-report." + format
		if len(cmd.Args) > 1 {
			path = cmd.Args[1]
		}
		f, err := os.Create(path)
		if err != nil {
			m.status = err.Error()
			return m, nil
		}
		err = report.Write(f, format, m.res, false)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			m.status = err.Error()
		} else {
			m.status = "wrote " + path
		}
	case "/diff", "/baseline":
		m.status = cmd.Name + " is available on `faultline scan` via --diff and --baseline"
	default:
		m.status = "unknown command " + cmd.Name
	}
	return m, nil
}

func (m Model) explain(args []string) string {
	if len(args) == 0 {
		return "usage: /explain <id>"
	}
	id := args[0]
	for _, f := range m.res.Findings {
		if f.Fingerprint == id || f.RuleID == id || strings.HasPrefix(f.Fingerprint, id) {
			var b strings.Builder
			fmt.Fprintf(&b, "%s %s\n%s\nconfidence=%s tier=%s reach=%s priority=%d\n%s %s %s\n",
				f.RuleID, f.Title, f.Description, f.Confidence, f.Tier, f.Reachability, f.Priority,
				f.Standards.OWASP2025, f.Standards.CWE, f.Standards.ASVS)
			for _, ev := range f.Evidence {
				fmt.Fprintf(&b, "- %s\n", ev)
			}
			for _, st := range f.Trace {
				fmt.Fprintf(&b, "%s %s:%d %s\n", st.Kind, st.File, st.Line, st.Message)
			}
			fmt.Fprintf(&b, "scenario: an attacker reaches %s and exercises %s\n", f.File, f.RuleID)
			if f.FixDiff != "" {
				fmt.Fprintf(&b, "fix:\n%s\n", f.FixDiff)
			}
			return b.String()
		}
	}
	return "no finding " + id
}

func (m Model) View() string {
	if m.quitting {
		return ""
	}
	var b strings.Builder
	title := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("81")).Render("faultline 2.0.0")
	if m.noColor {
		title = "faultline 2.0.0"
	}
	b.WriteString(title + "\n")
	for _, p := range m.phases {
		b.WriteString("✓ " + p + "\n")
	}
	b.WriteString(m.status + "\n\n")
	vis := m.visible()
	reviewN := 0
	for _, f := range m.res.Findings {
		if f.Tier == finding.TierReview {
			reviewN++
		}
	}
	if reviewN > 0 && !m.expanded {
		b.WriteString(fmt.Sprintf("▸ review (%d)  press o to expand\n", reviewN))
	}
	limit := 12
	if m.height > 20 {
		limit = m.height - 12
	}
	start := 0
	if m.cursor >= limit {
		start = m.cursor - limit + 1
	}
	for i := start; i < len(vis) && i < start+limit; i++ {
		f := vis[i]
		mark := "  "
		if i == m.cursor {
			mark = "> "
		}
		b.WriteString(fmt.Sprintf("%s%-8s %-22s %s:%d  %s\n", mark, f.Severity, f.RuleID, f.File, f.Line, f.Title))
	}
	if m.detail && m.cursor < len(vis) {
		f := vis[m.cursor]
		b.WriteString("\n" + f.Snippet + "\n")
		for _, ev := range f.Evidence {
			b.WriteString("  • " + ev + "\n")
		}
	}
	if len(m.menu) > 0 {
		b.WriteString("\n")
		for i, c := range m.menu {
			if i > 8 {
				break
			}
			b.WriteString("  " + c + "\n")
		}
	}
	b.WriteString("\n" + m.input.View() + "\n")
	return b.String()
}

func summary(res engine.ScanResult) string {
	a := report.BuildAudit(res)
	confirmed, likely, review := 0, 0, 0
	for _, f := range res.Findings {
		switch f.Tier {
		case finding.TierConfirmed:
			confirmed++
		case finding.TierLikely:
			likely++
		case finding.TierReview:
			review++
		}
	}
	return fmt.Sprintf("Grade %s  confirmed=%d likely=%d review=%d  files=%d", a.Grade, confirmed, likely, review, res.Files)
}
