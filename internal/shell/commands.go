package shell

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/fix"
	"github.com/aditya-c7/scanbase/internal/report"
	"github.com/aditya-c7/scanbase/internal/ui"
)

// find resolves a list number, fingerprint prefix or rule id.
func (m Model) find(id string) (engine.Finding, bool) {
	if n, err := strconv.Atoi(strings.TrimPrefix(id, "#")); err == nil && n > 0 && n <= len(m.visible()) {
		return m.at(n - 1)
	}
	for _, f := range m.res.Findings {
		if f.RuleID == id || (len(id) >= 4 && strings.HasPrefix(f.Fingerprint, strings.TrimPrefix(id, "#"))) {
			return f, true
		}
	}
	return engine.Finding{}, false
}

func (m Model) baselinePath() string {
	dir := m.res.Root
	if st, err := os.Stat(dir); err == nil && !st.IsDir() {
		dir = filepath.Dir(dir)
	}
	if cfg, err := engine.LoadConfig(m.res.Root); err == nil && cfg.Baseline != "" {
		if filepath.IsAbs(cfg.Baseline) {
			return cfg.Baseline
		}
		return filepath.Join(dir, cfg.Baseline)
	}
	return filepath.Join(dir, ".scanbase-baseline.json")
}

func (m Model) run(line string) (tea.Model, tea.Cmd) {
	cmd, ok := Parse(line)
	if !ok {
		return m, nil
	}
	say := func(format string, args ...any) (tea.Model, tea.Cmd) {
		s := fmt.Sprintf(format, args...)
		c := m.print("> " + line + "\n" + s)
		return m, c
	}
	arg := func(i int) string {
		if i < len(cmd.Args) {
			return cmd.Args[i]
		}
		return ""
	}
	if cmd.Name != "/quit" && cmd.Name != "/help" && m.scanning {
		m.status = "still scanning, try again in a moment"
		return m, nil
	}
	switch cmd.Name {
	case "/quit":
		m.quitting = true
		return m, tea.Quit
	case "/help":
		var b strings.Builder
		for _, c := range Commands {
			fmt.Fprintf(&b, "  %-10s %s\n", c, descriptions[c])
		}
		return say("%s", b.String())
	case "/scan":
		if arg(0) != "" {
			m.root = arg(0)
			m.diffRef, m.staged, m.baseline = "", false, ""
		}
		return m, m.rescan()
	case "/rescan":
		return m, m.rescan()
	case "/diff":
		m.diffRef, m.staged = "", false
		switch a := arg(0); a {
		case "off":
		case "--staged", "staged":
			m.staged = true
		case "":
			m.diffRef = "HEAD"
			if cfg, err := engine.LoadConfig(m.root); err == nil && cfg.Diff.Base != "" {
				m.diffRef = cfg.Diff.Base
			}
		default:
			m.diffRef = a
		}
		return m, m.rescan()
	case "/baseline":
		path := m.baselinePath()
		switch arg(0) {
		case "create":
			// A baseline must cover everything, so scan without diff or baseline.
			res, err := engine.Scan(engine.ScanOptions{Root: m.root, GitHistoryDepth: -1})
			if err == nil {
				err = engine.SaveBaseline(path, res.Findings)
			}
			if err != nil {
				return say("baseline: %v", err)
			}
			return say("saved %d findings to %s", len(res.Findings), path)
		case "compare":
			b, err := engine.LoadBaseline(path)
			if err != nil {
				return say("baseline: %v", err)
			}
			res, err := engine.Scan(engine.ScanOptions{Root: m.root, GitHistoryDepth: -1})
			if err != nil {
				return say("baseline: %v", err)
			}
			c := engine.CompareBaseline(res.Findings, b)
			return say("new %d  existing %d  fixed %d\n%s", len(c.New), len(c.Existing), len(c.Fixed), m.rows(c.New))
		case "off":
			m.baseline = "off"
			return m, m.rescan()
		case "":
			return say("usage: /baseline create|compare|off")
		default:
			m.baseline = arg(0)
			return m, m.rescan()
		}
	case "/list":
		return say("%s", m.rows(m.visible()))
	case "/filter":
		m.filter = strings.Join(cmd.Args, " ")
		m.cursor = 0
		return say("%s", m.rows(m.visible()))
	case "/show":
		switch arg(0) {
		case "review":
			m.showReview = true
		case "suppressed":
			m.showSupp = true
		case "all":
			m.showReview, m.showSupp = true, true
			m.filter = ""
		default:
			m.showReview, m.showSupp = false, false
			m.filter = ""
		}
		m.cursor = 0
		return say("%s", m.rows(m.visible()))
	case "/surface":
		s := m.res.Surface
		var b strings.Builder
		fmt.Fprintf(&b, "entry points %d  unauthenticated %d  public binds %d\n", len(s.Entries), len(s.Unauth), len(s.Binds))
		for _, e := range s.Entries {
			fmt.Fprintf(&b, "  %-8s %s:%d  %s %s\n", e.Kind, e.File, e.Line, codeframe.Redact(e.Detail), e.Auth)
		}
		return say("%s", codeframe.Clean(b.String()))
	case "/supply", "/deps", "/combos", "/secrets":
		prefix := map[string]string{"/supply": "supply.", "/deps": "osv.", "/combos": "combo.", "/secrets": "secret."}[cmd.Name]
		m.filter, m.cursor = prefix, 0
		return say("%s", m.rows(m.visible()))
	case "/explain":
		if arg(0) == "" {
			return say("usage: /explain <n|rule>")
		}
		if f, ok := m.find(arg(0)); ok {
			return say("%s", m.frame(f, false))
		}
		if text, ok := codeframe.Explain(arg(0)); ok {
			return say("%s", text)
		}
		return say("no finding or rule %s", arg(0))
	case "/fix":
		return say("%s", m.fix(cmd.Args))
	case "/suppress":
		f, ok := m.find(arg(0))
		if !ok || len(cmd.Args) < 2 {
			return say("usage: /suppress <n> <reason>")
		}
		if err := fix.Suppress(m.res.Root, f, strings.Join(cmd.Args[1:], " ")); err != nil {
			return say("not suppressed: %v", err)
		}
		c := m.print("> " + line + "\nadded scanbase-ignore above " + f.File + ":" + strconv.Itoa(f.Line))
		return m, tea.Sequence(c, m.rescan())
	case "/export", "/report":
		format := strings.ToLower(arg(0))
		if format == "" {
			format = "md"
		}
		if !report.ValidFormat(format) {
			return say("unknown format %s", format)
		}
		path := arg(1)
		if path == "" {
			ext := map[string]string{"text": "txt", "markdown": "md", "github": "txt"}[format]
			if ext == "" {
				ext = format
			}
			path = "scanbase-report." + ext
		}
		if err := export(path, format, m.res); err != nil {
			return say("export: %v", err)
		}
		return say("wrote %s", path)
	}
	return say("unknown command %s (try /help)", cmd.Name)
}

func export(path, format string, res engine.ScanResult) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	err = report.Write(f, format, res, false)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// fix previews or applies safe fixes: /fix [n], /fix apply [n].
func (m Model) fix(args []string) string {
	apply, unsafe, id := false, false, ""
	for _, a := range args {
		switch a {
		case "apply":
			apply = true
		case "--unsafe":
			unsafe = true
		default:
			id = a
		}
	}
	opts := fix.Options{Unsafe: unsafe && !apply}
	fs := m.res.Findings
	if id != "" {
		f, ok := m.find(id)
		if !ok {
			return "no finding " + id
		}
		fs = []engine.Finding{f}
		opts.Files = []string{f.File}
		opts.Fingerprint = f.Fingerprint
	} else if m.res.Diff == nil {
		opts.Files = fix.HygieneFiles(m.res.Root)
	}
	plan, err := fix.Build(m.res.Root, fs, opts)
	if err != nil {
		return "fix: " + err.Error()
	}
	if m.res.Diff != nil && m.res.Diff.Staged {
		if apply {
			return "fix: staged scans read the index; run /diff off before applying"
		}
	}
	if !apply {
		text := ui.ColorDiff(!m.noColor, plan.Render(10))
		if plan.Patches() > 0 {
			text += "preview only. /fix apply " + id + " writes the safe fixes"
		}
		return text
	}
	done, skipped, err := plan.Apply(m.res.Root, true)
	if err != nil {
		return "fix: " + err.Error()
	}
	text := fmt.Sprintf("applied safe fixes to %d files (backups in .scanbase-backup/)", len(done))
	for _, f := range done {
		text += "\n  " + f
	}
	for _, s := range skipped {
		text += "\n  " + s
	}
	if len(done) > 0 {
		text += "\n/rescan to verify"
	}
	return text
}
