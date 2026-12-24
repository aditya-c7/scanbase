package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/fix"
	"github.com/aditya-c7/scanbase/internal/gitdiff"
	"github.com/aditya-c7/scanbase/internal/ui"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func cmdFix(args []string) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "write safe fixes")
	fs.Bool("dry-run", true, "preview only (the default)")
	unsafe := fs.Bool("unsafe", false, "also preview unsafe fixes")
	var rules list
	fs.Var(&rules, "rule", "limit to a rule id (repeatable)")
	fingerprint := fs.String("finding", "", "limit to one fingerprint")
	diff := fs.String("diff", "", "only fix findings introduced since this ref")
	staged := fs.Bool("staged", false, "only fix findings introduced by staged changes")
	noBackup := fs.Bool("no-backup", false, "do not back up changed files")
	check := fs.Bool("check", false, "exit 1 if a safe fix is available")
	color := fs.String("color", "auto", "auto|always|never")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	root, code, ok := rootOf(pos)
	if !ok {
		return code
	}
	dryRunOff := false
	fs.Visit(func(f *flag.Flag) { dryRunOff = dryRunOff || (f.Name == "dry-run" && f.Value.String() == "false") })
	switch {
	case !validColor(*color):
		fmt.Fprintln(stderr, "--color must be auto, always or never")
		return exitUsage
	case *apply && *check:
		fmt.Fprintln(stderr, "use either --apply or --check")
		return exitUsage
	case dryRunOff && !*apply:
		fmt.Fprintln(stderr, "use --apply to write fixes")
		return exitUsage
	case *staged && *diff != "":
		fmt.Fprintln(stderr, "use either --diff or --staged")
		return exitUsage
	}
	cfg, err := loadConfig(root)
	if err != nil {
		return fail("fix", err)
	}
	so := engine.ScanOptions{Root: root, GitHistoryDepth: -1, DiffRef: *diff, Staged: *staged, Config: &cfg}
	cfg.Apply(&so)
	res, err := engine.Scan(so)
	if err != nil {
		return fail("fix", err)
	}
	opts := fix.Options{Rules: rules, Fingerprint: *fingerprint, Unsafe: *unsafe && !*apply && !*check}
	if res.Diff == nil {
		opts.Files = fix.HygieneFiles(res.Root)
	} else {
		dir := res.Root
		if st, err := os.Stat(dir); err == nil && !st.IsDir() {
			dir = filepath.Dir(dir)
		}
		changes, err := gitdiff.Collect(dir, *diff, *staged)
		if err != nil {
			return fail("fix", err)
		}
		for file := range changes.Lines {
			opts.Files = append(opts.Files, file)
		}
	}
	plan, err := fix.Build(res.Root, res.Findings, opts)
	if err != nil {
		return fail("fix", err)
	}
	fmt.Fprint(stdout, ui.ColorDiff(colorEnabled(*color, false), plan.Render(20)))
	switch {
	case *check:
		if plan.Patches() > 0 {
			return exitPolicy
		}
	case *apply:
		if *unsafe {
			fmt.Fprintln(stdout, "note: --unsafe fixes are preview only and were not applied")
		}
		done, skipped, err := plan.Apply(res.Root, !*noBackup)
		if err != nil {
			return fail("fix", err)
		}
		for _, s := range skipped {
			fmt.Fprintln(stdout, s)
		}
		fmt.Fprintf(stdout, "applied safe fixes to %d files\n", len(done))
		if len(done) > 0 && !*noBackup {
			fmt.Fprintln(stdout, "originals saved in .scanbase-backup/")
		}
	default:
		if plan.Patches() > 0 {
			fmt.Fprintln(stdout, "dry run: nothing was written. Run scanbase fix --apply to write safe fixes.")
		}
	}
	return exitOK
}

func cmdBaseline(args []string) int {
	if len(args) == 0 || (args[0] != "create" && args[0] != "compare") {
		fmt.Fprintln(stderr, "usage: scanbase baseline create|compare [path] [--file F]")
		return exitUsage
	}
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	file := fs.String("file", "", "baseline file (default: config baseline or .scanbase-baseline.json)")
	failOn := fs.String("fail-on", "", "compare: exit 1 if a new confirmed finding is at or above this severity")
	pos, code, ok := parse(fs, args[1:])
	if !ok {
		return code
	}
	root, code, ok := rootOf(pos)
	if !ok {
		return code
	}
	sev, err := engine.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	cfg, err := loadConfig(root)
	if err != nil {
		return fail("baseline", err)
	}
	path := *file
	if path == "" {
		path = cfg.Baseline
		if path == "" {
			path = ".scanbase-baseline.json"
		}
		dir := root
		if st, err := os.Stat(root); err == nil && !st.IsDir() {
			dir = filepath.Dir(root)
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
	}
	// Scan without any baseline so both commands see every finding.
	so := engine.ScanOptions{Root: root, GitHistoryDepth: -1, Config: &cfg}
	cfg.Apply(&so)
	so.Baseline = ""
	res, err := engine.Scan(so)
	if err != nil {
		return fail("baseline", err)
	}
	if args[0] == "create" {
		if err := engine.SaveBaseline(path, res.Findings); err != nil {
			return fail("baseline", err)
		}
		fmt.Fprintf(stdout, "saved %d findings to %s\n", len(res.Findings), path)
		return exitOK
	}
	b, err := engine.LoadBaseline(path)
	if err != nil {
		return fail("baseline", err)
	}
	c := engine.CompareBaseline(res.Findings, b)
	fmt.Fprintf(stdout, "new %d  existing %d  fixed %d\n", len(c.New), len(c.Existing), len(c.Fixed))
	for _, f := range c.New {
		fmt.Fprintf(stdout, "  new    %-8s %s  %s:%d\n", f.Severity, f.RuleID, codeframe.Clean(f.File), f.Line)
	}
	for _, e := range c.Fixed {
		fmt.Fprintf(stdout, "  fixed  %-8s %s  %s\n", e.Severity, codeframe.Clean(e.RuleID), codeframe.Clean(e.File))
	}
	if sev != "" {
		for _, f := range engine.FailFindings(c.New, false) {
			if f.Severity.Rank() >= sev.Rank() {
				return exitPolicy
			}
		}
	}
	return exitOK
}

var ruleAliases = map[string]string{"gha.pwn-request": "gha.pwn-request-checkout"}

func cmdExplain(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: scanbase explain <rule>")
		return exitUsage
	}
	rule := args[0]
	if full, ok := ruleAliases[rule]; ok {
		rule = full
	}
	text, ok := codeframe.Explain(rule)
	if !ok {
		fmt.Fprintf(stderr, "unknown rule %q\n", args[0])
		return exitUsage
	}
	fmt.Fprint(stdout, text)
	return exitOK
}
