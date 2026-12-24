package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aditya-c7/faultline/internal/demo"
	"github.com/aditya-c7/faultline/internal/engine"
	"github.com/aditya-c7/faultline/internal/report"
	"github.com/aditya-c7/faultline/internal/shell"
	"github.com/aditya-c7/faultline/internal/tui"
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
	case "version", "--version", "-v":
		fmt.Println("faultline", report.Version)
		return 0
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		if !strings.HasPrefix(args[0], "-") {
			if stdinTTY() && isTTY() && len(args) == 1 {
				return cmdShell(args)
			}
			return cmdScan(args, false)
		}
		printUsage()
		return 2
	}
}

func cmdShell(args []string) int {
	root := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		root = args[0]
	}
	if err := shell.Run(root); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

func cmdScan(args []string, interactive bool) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	format := fs.String("format", "text", "output format: text|json|sarif|md|html")
	severity := fs.String("severity", "", "minimum severity: low|medium|high|critical")
	failOn := fs.String("fail-on", "", "exit 1 if any finding is at or above this severity")
	diff := fs.String("diff", "", "only report findings on lines changed vs git ref")
	history := fs.Bool("git-history", false, "scan recent git history for secrets")
	historyDepth := fs.Int("git-history-depth", 200, "git history commits to scan; 0 means full history")
	osvFlag := fs.Bool("osv", false, "query OSV.dev for vulnerable dependencies")
	baseline := fs.String("baseline", "", "ignore findings present in this baseline file")
	saveBaseline := fs.String("save-baseline", "", "write current finding fingerprints to this file")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	showSuppressed := fs.Bool("show-suppressed", false, "include inline-suppressed findings")
	includeUnreach := fs.Bool("include-unreachable", false, "let unreachable findings trigger --fail-on")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return 2
	}
	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}
	minSev, err := engine.ParseSeverity(*severity)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	failSev, err := engine.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	depth := *historyDepth
	res, err := engine.Scan(engine.ScanOptions{
		Root:               root,
		MinSeverity:        minSev,
		DiffRef:            *diff,
		GitHistory:         *history,
		GitHistoryDepth:    depth,
		OSV:                *osvFlag,
		Baseline:           *baseline,
		ShowSuppressed:     *showSuppressed,
		IncludeUnreachable: *includeUnreach,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		return 2
	}

	if *saveBaseline != "" {
		if err := engine.SaveBaseline(*saveBaseline, res.Findings); err != nil {
			fmt.Fprintln(os.Stderr, "save-baseline:", err)
			return 2
		}
	}

	if interactive {
		if err := tui.Run(res.Root, res.Findings); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	} else {
		color := !*noColor && isTTY() && os.Getenv("NO_COLOR") == ""
		if err := report.Write(os.Stdout, *format, res, color); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}

	if failSev != "" {
		for _, f := range engine.FailFindings(res.Findings, *includeUnreach) {
			if f.Severity.Rank() >= failSev.Rank() {
				return 1
			}
		}
	}
	return 0
}

func cmdDemo(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	format := fs.String("format", "text", "output format")
	interactive := fs.Bool("tui", false, "open the TUI after scanning the demo repo")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir, err := demo.Materialize()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(dir)
	fmt.Fprintln(os.Stderr, demo.Banner(dir))
	res, err := engine.Scan(engine.ScanOptions{Root: dir, GitHistoryDepth: -1})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *interactive {
		return exitTUI(res)
	}
	if err := report.Write(os.Stdout, *format, res, isTTY() && os.Getenv("NO_COLOR") == ""); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

func exitTUI(res engine.ScanResult) int {
	if err := tui.Run(res.Root, res.Findings); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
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
	fmt.Fprintf(os.Stderr, `faultline — static bug & vulnerability hunter

Usage:
  faultline                 interactive shell when stdin and stdout are a TTY
  faultline shell [path]
  faultline scan [path] [flags]
  faultline tui  [path] [flags]
  faultline demo [--format text|json|sarif|md|html] [--tui]
  faultline version

Scan flags:
  --format text|json|sarif|md|html
  --severity low|medium|high|critical
  --fail-on high
  --diff <git-ref>
  --git-history
  --git-history-depth N
  --osv
  --baseline <file>
  --save-baseline <file>
  --show-suppressed
  --include-unreachable
  --no-color
`)
}

func reorderFlags(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && needsValue(a) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func needsValue(flag string) bool {
	switch strings.TrimLeft(flag, "-") {
	case "format", "severity", "fail-on", "diff", "baseline", "save-baseline", "git-history-depth":
		return true
	}
	return false
}
