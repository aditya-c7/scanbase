// Command scanbase is a static bug and vulnerability hunter.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/demo"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/report"
	"github.com/aditya-c7/scanbase/internal/shell"
	"github.com/aditya-c7/scanbase/internal/tui"
	"github.com/aditya-c7/scanbase/internal/ui"
)

// Exit codes.
const (
	exitOK     = 0
	exitPolicy = 1
	exitUsage  = 2
	exitScan   = 3
)

var (
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		if stdinTTY() && isTTY() {
			return cmdShell(nil)
		}
		return cmdScan([]string{"."}, false)
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], false)
	case "tui":
		return cmdScan(args[1:], true)
	case "shell":
		return cmdShell(args[1:])
	case "demo":
		return cmdDemo(args[1:])
	case "sbom":
		return cmdSBOM(args[1:])
	case "fix":
		return cmdFix(args[1:])
	case "baseline":
		return cmdBaseline(args[1:])
	case "init":
		return cmdInit(args[1:])
	case "explain":
		return cmdExplain(args[1:])
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "scanbase", report.Version)
		return exitOK
	case "help", "-h", "--help":
		printUsage()
		return exitOK
	default:
		if !strings.HasPrefix(args[0], "-") && stdinTTY() && isTTY() && len(args) == 1 {
			if _, err := os.Stat(args[0]); err == nil {
				return cmdShell(args)
			}
		}
		if !strings.HasPrefix(args[0], "-") {
			if _, err := os.Stat(args[0]); err != nil {
				fmt.Fprintf(stderr, "unknown command or path %q\n", args[0])
				return exitUsage
			}
		}
		return cmdScan(args, false)
	}
}

// parse accepts flags before or after positional arguments and returns the positionals.
func parse(fs *flag.FlagSet, args []string) ([]string, int, bool) {
	fs.SetOutput(stderr)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, exitOK, false
			}
			return nil, exitUsage, false
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, exitOK, true
		}
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), exitOK, true
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func rootOf(pos []string) (string, int, bool) {
	switch len(pos) {
	case 0:
		return ".", exitOK, true
	case 1:
		return pos[0], exitOK, true
	}
	fmt.Fprintf(stderr, "expected one path, got %q\n", pos)
	return "", exitUsage, false
}

// fail prints err and maps it to an exit code.
func fail(prefix string, err error) int {
	fmt.Fprintf(stderr, "%s: %v\n", prefix, err)
	if errors.Is(err, engine.ErrConfig) {
		return exitUsage
	}
	return exitScan
}

func cmdShell(args []string) int {
	root := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		root = args[0]
	}
	if _, err := engine.LoadConfig(root); err != nil {
		return fail("shell", err)
	}
	if err := shell.Run(root); err != nil {
		return fail("shell", err)
	}
	return exitOK
}

// colorEnabled resolves --color against NO_COLOR, FORCE_COLOR and the terminal.
func colorEnabled(mode string, toFile bool) bool {
	switch mode {
	case "always":
		return true
	case "never":
		return false
	}
	if os.Getenv("NO_COLOR") != "" || toFile {
		return false
	}
	if v := os.Getenv("FORCE_COLOR") + os.Getenv("CLICOLOR_FORCE"); v != "" && v != "0" {
		return true
	}
	return isTTY()
}

func validColor(mode string) bool { return mode == "auto" || mode == "always" || mode == "never" }

func loadConfig(root string) (engine.Config, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return engine.Config{}, err
	}
	return engine.LoadConfig(abs)
}

func cmdScan(args []string, interactive bool) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	format := fs.String("format", "text", "output format: text|json|sarif|md|html|github")
	var output string
	fs.StringVar(&output, "output", "", "write the report to this file")
	fs.StringVar(&output, "o", "", "shorthand for --output")
	severity := fs.String("severity", "", "minimum severity: low|medium|high|critical")
	failOn := fs.String("fail-on", "", "exit 1 if a confirmed finding is at or above this severity")
	maxFindings := fs.Int("max-findings", -1, "exit 1 if confirmed and likely findings exceed N")
	diff := fs.String("diff", "", "only report findings introduced since merge-base with this ref")
	staged := fs.Bool("staged", false, "only report findings introduced by staged changes")
	history := fs.Bool("git-history", false, "scan recent git history for secrets")
	historyDepth := fs.Int("git-history-depth", 200, "git history commits to scan; 0 means full history")
	osvFlag := fs.Bool("osv", false, "query OSV.dev for vulnerable dependencies")
	baseline := fs.String("baseline", "", "ignore findings present in this baseline file")
	saveBaseline := fs.String("save-baseline", "", "write current finding fingerprints to this file")
	showReview := fs.Bool("show-review", false, "show review-tier findings in text output")
	verbose := fs.Bool("verbose", false, "print a code frame for every repeat of a rule")
	color := fs.String("color", "auto", "auto|always|never")
	noColor := fs.Bool("no-color", false, "same as --color never")
	showSuppressed := fs.Bool("show-suppressed", false, "include inline-suppressed findings")
	allowIncomplete := fs.Bool("allow-incomplete", false, "do not fail closed when the scan could not examine every input")
	includeUnreach := fs.Bool("include-unreachable", false, "let unreachable findings trigger --fail-on")
	verifyFlag := fs.Bool("verify-secrets", false, "send found credentials to their provider to check if they are live (read-only)")
	offline := fs.Bool("offline", false, "no network: use cached advisory data only")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	root, code, ok := rootOf(pos)
	if !ok {
		return code
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, format+"\n", a...)
		return exitUsage
	}
	if !report.ValidFormat(*format) {
		return usage("unknown --format %q", *format)
	}
	if !validColor(*color) {
		return usage("--color must be auto, always or never")
	}
	if *staged && *diff != "" {
		return usage("use either --diff or --staged")
	}
	if *noColor {
		*color = "never"
	}
	minSev, err := engine.ParseSeverity(*severity)
	if err != nil {
		return usage("--severity: %v", err)
	}
	failSev, err := engine.ParseSeverity(*failOn)
	if err != nil {
		return usage("--fail-on: %v", err)
	}
	cfg, err := loadConfig(root)
	if err != nil {
		return fail("scan", err)
	}
	if failSev == "" {
		failSev, _ = engine.ParseSeverity(cfg.FailOn)
	}
	if *maxFindings < 0 && cfg.MaxFindings > 0 {
		*maxFindings = cfg.MaxFindings
	}

	opts := engine.ScanOptions{
		Root: root, MinSeverity: minSev, DiffRef: *diff, Staged: *staged,
		GitHistory: *history, GitHistoryDepth: *historyDepth, OSV: *osvFlag, Baseline: *baseline,
		ShowSuppressed: *showSuppressed, IncludeUnreachable: *includeUnreach, Config: &cfg,
		VerifySecrets: *verifyFlag, Offline: *offline,
	}
	if *verifyFlag && !*offline {
		fmt.Fprintln(stderr, "note: --verify-secrets sends candidate credentials to their own providers")
	}
	cfg.Apply(&opts)
	if *saveBaseline != "" {
		opts.Baseline = *baseline // a new baseline must not be filtered by the old one
	}
	res, err := engine.Scan(opts)
	if err != nil {
		return fail("scan", err)
	}
	if *saveBaseline != "" {
		if err := engine.SaveBaseline(*saveBaseline, res.Findings); err != nil {
			return fail("save-baseline", err)
		}
	}

	switch {
	case interactive:
		if err := tui.Run(res); err != nil {
			return fail("tui", err)
		}
	default:
		width := 100
		if output == "" {
			width = ui.Width(os.Stdout)
		}
		ro := report.Options{Width: width, Color: colorEnabled(*color, output != ""), ShowReview: *showReview || cfg.ShowReview, Verbose: *verbose}
		var buf bytes.Buffer
		if err := report.WriteOptions(&buf, *format, res, ro); err != nil {
			return fail("report", err)
		}
		if output == "" {
			if _, err := stdout.Write(buf.Bytes()); err != nil {
				return fail("report", err)
			}
		} else {
			if err := os.WriteFile(output, buf.Bytes(), 0o644); err != nil {
				return fail("report", err)
			}
			fmt.Fprintf(stderr, "wrote %s  %s\n", output, report.Summary(res))
			if d := report.DiffLine(res); d != "" {
				fmt.Fprintln(stderr, d)
			}
		}
	}

	if failSev != "" {
		for _, f := range engine.FailFindings(res.Findings, *includeUnreach) {
			if f.Severity.Rank() >= failSev.Rank() {
				fmt.Fprintf(stderr, "policy failed: findings at or above %s\n", failSev)
				return exitPolicy
			}
		}
	}
	if *maxFindings >= 0 {
		active := 0
		for _, f := range res.Findings {
			if f.CountsTowardGrade() {
				active++
			}
		}
		if active > *maxFindings {
			fmt.Fprintf(stderr, "policy failed: %d findings, max %d\n", active, *maxFindings)
			return exitPolicy
		}
	}
	if res.IsIncomplete() && !*allowIncomplete && (failSev != "" || *maxFindings >= 0) {
		fmt.Fprintf(stderr, "scan incomplete: %s\n", incompleteSummary(res))
		return exitScan
	}
	return exitOK
}

func incompleteSummary(res engine.ScanResult) string {
	if len(res.Incomplete) == 0 {
		return "unknown"
	}
	return res.Incomplete[0].Component + ": " + res.Incomplete[0].Reason
}

func cmdDemo(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	format := fs.String("format", "text", "output format")
	interactive := fs.Bool("tui", false, "open the TUI after scanning the demo repo")
	color := fs.String("color", "auto", "auto|always|never")
	if _, code, ok := parse(fs, args); !ok {
		return code
	}
	if !report.ValidFormat(*format) {
		fmt.Fprintf(stderr, "unknown --format %q\n", *format)
		return exitUsage
	}
	if !validColor(*color) {
		fmt.Fprintln(stderr, "--color must be auto, always or never")
		return exitUsage
	}
	dir, err := demo.Materialize()
	if err != nil {
		return fail("demo", err)
	}
	defer os.RemoveAll(dir)
	fmt.Fprintln(stderr, demo.Banner(dir))
	res, err := engine.Scan(engine.ScanOptions{Root: dir, GitHistoryDepth: -1})
	if err != nil {
		return fail("demo", err)
	}
	if *interactive {
		if err := tui.Run(res); err != nil {
			return fail("tui", err)
		}
		return exitOK
	}
	if err := report.WriteOptions(stdout, *format, res, report.Options{Color: colorEnabled(*color, false), ShowReview: true, Width: ui.Width(os.Stdout)}); err != nil {
		return fail("report", err)
	}
	return exitOK
}

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func stdinTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func printUsage() {
	fmt.Fprint(stderr, ui.Welcome{Version: report.Version, Color: helpColor(), Width: ui.Width(os.Stderr)}.Render())
	fmt.Fprint(stderr, `
Usage:
  scanbase                          interactive shell when run in a terminal
  scanbase shell [path]
  scanbase scan [path] [flags]
  scanbase tui  [path] [flags]
  scanbase fix  [path] [flags]      preview safe fixes; --apply writes them
  scanbase baseline create|compare [path] [--file F]
  scanbase init [path] [--force] [--with-baseline] [--ci=false]
  scanbase explain <rule>
  scanbase demo [--format F] [--tui] [--color auto|always|never]
  scanbase sbom [path] [--output file] [--stable] [--exclude-dev]
  scanbase version

Scan flags:
  --format text|json|sarif|md|html|github
  -o, --output FILE
  --severity low|medium|high|critical
  --fail-on low|medium|high|critical
  --max-findings N
  --diff REF            only findings introduced since merge-base(REF, HEAD)
  --staged              only findings introduced by staged changes
  --show-review         include review-tier findings in text output
  --git-history
  --git-history-depth N  commits to scan; 0 means full history
  --osv                query OSV.dev for vulnerable dependencies
  --offline            use cached advisory data only
  --verify-secrets     check found credentials with their provider (read-only)
  --baseline <file>
  --save-baseline <file>
  --show-suppressed
  --verbose
  --color auto|always|never
  --include-unreachable
  --allow-incomplete    do not exit 3 when a gated scan is incomplete

Fix flags:
  --apply               write safe fixes (backups in .scanbase-backup/)
  --unsafe              also preview unsafe fixes (never applied)
  --rule ID             limit to a rule (repeatable)
  --finding FP          limit to one fingerprint
  --diff REF, --staged  only what diff mode reports
  --no-backup
  --check               exit 1 if a safe fix is available
  --color auto|always|never

Exit codes: 0 pass, 1 policy failed, 2 usage or config error, 3 scan error
`)
}

// helpColor decides color for help text, which goes to stderr.
func helpColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stderr.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
