package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/aditya-c7/faultline/internal/combo"
	"github.com/aditya-c7/faultline/internal/finding"
	"github.com/aditya-c7/faultline/internal/gitdiff"
	"github.com/aditya-c7/faultline/internal/golang"
	"github.com/aditya-c7/faultline/internal/osv"
	"github.com/aditya-c7/faultline/internal/polyglot"
	"github.com/aditya-c7/faultline/internal/reach"
	"github.com/aditya-c7/faultline/internal/secrets"
	"github.com/aditya-c7/faultline/internal/supply"
	"github.com/aditya-c7/faultline/internal/surface"
)

// ScanOptions controls a scan.
type ScanOptions struct {
	Root               string
	MinSeverity        Severity
	DiffRef            string
	GitHistory         bool
	GitHistoryDepth    int
	OSV                bool
	Baseline           string
	SkipDemo           bool
	Config             *Config
	ShowSuppressed     bool
	IncludeUnreachable bool
	Progress           func(phase string)
}

// ScanResult is the output of a scan.
type ScanResult struct {
	Root     string
	Findings []Finding
	Files    int
	Duration time.Duration
	Warnings []string
	Surface  surface.Report
	Phases   []string
}

func (o ScanOptions) note(phase string, res *ScanResult) {
	res.Phases = append(res.Phases, phase)
	if o.Progress != nil {
		o.Progress(phase)
	}
}

// Scan walks root and runs all enabled engines.
func Scan(opts ScanOptions) (ScanResult, error) {
	start := time.Now()
	root := opts.Root
	if root == "" {
		root = "."
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return ScanResult{}, err
	}

	cfg := Config{}
	if opts.Config != nil {
		cfg = *opts.Config
	} else {
		loaded, err := LoadConfig(abs)
		if err != nil {
			return ScanResult{}, fmt.Errorf("config: %w", err)
		}
		cfg = loaded
	}

	skipDemo := opts.SkipDemo
	if !ShouldScanDemo(abs) && !opts.SkipDemo {
		skipDemo = true
	}
	if ShouldScanDemo(abs) {
		skipDemo = false
	}

	files, err := Walk(WalkOptions{Root: abs, SkipDemo: skipDemo, RespectGitignore: true})
	if err != nil {
		return ScanResult{}, err
	}
	var result ScanResult
	opts.note(fmt.Sprintf("Discover (%d files)", len(files)), &result)

	surfIn := make([]surface.Input, 0, len(files))
	reachIn := make([]reach.File, 0, len(files))
	supplyIn := make([]supply.File, 0, len(files))
	for _, f := range files {
		surfIn = append(surfIn, surface.Input{Rel: f.Rel, Lines: f.Lines})
		reachIn = append(reachIn, reach.File{Rel: f.Rel, Lines: f.Lines})
		supplyIn = append(supplyIn, supply.File{Path: f.Path, Rel: f.Rel, Content: f.Content, Lines: f.Lines})
	}
	surf := surface.MapFiles(surfIn)
	opts.note("Attack surface", &result)

	var findings []Finding
	var goFiles []golang.SourceFile
	goOpts := golang.Options{ExtraSources: cfg.Taint.Sources, ExtraSinks: cfg.Taint.Sinks}
	fileLines := map[string][]string{}

	for _, f := range files {
		if cfg.IgnoredPath(f.Rel) {
			continue
		}
		fileLines[f.Rel] = f.Lines
		fileLines[f.Path] = f.Lines
		if golang.IsGoFile(f.Path) {
			goFiles = append(goFiles, golang.SourceFile{Path: f.Path, Src: f.Content})
		} else {
			findings = append(findings, polyglot.Analyze(f.Path, f.Content)...)
		}
		findings = append(findings, secrets.ScanFile(f.Path, f.Content)...)
		if len(cfg.CustomRules) > 0 {
			findings = append(findings, ApplyCustomRules(f.Path, f.Rel, f.Content, cfg.CustomRules)...)
		}
	}

	for _, group := range golang.GroupByDir(goFiles) {
		findings = append(findings, golang.AnalyzePackage(group, goOpts)...)
	}
	opts.note("Go AST", &result)
	opts.note("JS/TS/Py lex", &result)
	opts.note("Secrets", &result)

	var warnings []string
	mans := make([]osv.Manifest, 0, len(files))
	for _, f := range files {
		mans = append(mans, osv.Manifest{Path: f.Path, Rel: f.Rel, Content: f.Content, Lines: f.Lines})
	}
	pkgs, drifts := osv.ResolvePackages(mans)
	for _, d := range drifts {
		findings = append(findings, supply.DriftFindings(d.Name, d.Detail))
	}
	if opts.OSV {
		client := osv.NewClient()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		osvFindings, err := client.Audit(ctx, pkgs)
		cancel()
		if err != nil {
			warnings = append(warnings, err.Error())
		} else {
			findings = append(findings, osvFindings...)
		}
	}
	opts.note("Lockfiles/OSV", &result)

	findings = append(findings, supply.Analyze(supplyIn)...)
	opts.note("Supply chain", &result)

	graph := reach.Build(reachIn)
	reach.Tag(findings, graph)
	reach.GroupRootCause(findings)

	if opts.GitHistory {
		histRoot := abs
		if infoIsFile(abs) {
			histRoot = filepath.Dir(abs)
		}
		depth := opts.GitHistoryDepth
		if depth == 0 && !opts.GitHistory {
			depth = 200
		}
		if opts.GitHistoryDepth == 0 {
			// 0 means full history when the flag is explicitly set by the CLI defaulting logic.
			// ScanOptions uses GitHistoryDepth < 0 as "unset, default 200".
		}
		if opts.GitHistoryDepth < 0 {
			depth = 200
		} else {
			depth = opts.GitHistoryDepth
		}
		hist, err := gitdiff.HistorySecrets(histRoot, depth)
		if err != nil {
			warnings = append(warnings, err.Error())
		} else {
			findings = append(findings, hist...)
		}
	}

	Relativize(findings, abs)

	postPass(findings, fileLines, surf)
	findings = append(findings, combo.Find(findings, surf)...)
	opts.note("Toxic combos", &result)

	postPass(findings, fileLines, surf)
	opts.note("Priority score", &result)

	if opts.DiffRef != "" {
		diffRoot := abs
		if infoIsFile(abs) {
			diffRoot = filepath.Dir(abs)
		}
		changed, err := gitdiff.Diff(diffRoot, opts.DiffRef)
		if err != nil {
			return ScanResult{}, err
		}
		findings = gitdiff.Filter(findings, changed, diffRoot)
	}

	filtered := findings[:0]
	for _, f := range findings {
		if cfg.Disabled(f.RuleID) {
			continue
		}
		if f.Tier == finding.TierSuppressed && !opts.ShowSuppressed {
			continue
		}
		filtered = append(filtered, f)
	}
	findings = filtered

	findings = Dedup(findings)
	AssignFingerprints(findings)

	if opts.Baseline != "" {
		b, err := LoadBaseline(opts.Baseline)
		if err != nil {
			return ScanResult{}, fmt.Errorf("baseline: %w", err)
		}
		findings = FilterBaseline(findings, b)
	}

	findings = FilterSeverity(findings, opts.MinSeverity)
	finding.SortFindings(findings)

	result.Root = abs
	result.Findings = findings
	result.Files = len(files)
	result.Duration = time.Since(start)
	result.Warnings = warnings
	result.Surface = surf
	return result, nil
}

func postPass(fs []Finding, lines map[string][]string, surf surface.Report) {
	for i := range fs {
		f := &fs[i]
		srcLines := lines[f.File]
		if f.EnclosingSymbol == "" {
			f.EnclosingSymbol = finding.EnrichSymbol(srcLines, f.Line)
		}
		if len(f.Evidence) == 0 {
			f.Evidence = []string{"matched rule " + f.RuleID}
		}
		if finding.TestPath(f.File) && f.Tier != finding.TierSuppressed {
			f.Tier = finding.TierReview
			f.Confidence = finding.ConfidenceLow
			f.Reachability = finding.ReachTestOnly
			f.Evidence = appendUnique(f.Evidence, "test/fixture path")
		}
		f.Evidence = uniqueStrings(f.Evidence)
		finding.MapStandards(f)
		finding.AssignTier(f)
		exposed := surface.Hotspot(surf, f.File, f.Line)
		if exposed {
			f.Evidence = appendUnique(f.Evidence, "located on an unauthenticated or publicly bound entry point")
		}
		f.Priority = finding.ScorePriority(*f, exposed, f.Category == finding.CatToxic)
		if f.VerifyCommand == "" {
			f.VerifyCommand = "faultline scan " + f.File
		}
		if f.FixDiff == "" && f.Remediation != "" {
			f.FixDiff = "# " + f.Remediation
		}
	}
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func appendUnique(in []string, s string) []string {
	for _, e := range in {
		if e == s {
			return in
		}
	}
	return append(in, s)
}

func infoIsFile(path string) bool {
	return !strings.HasSuffix(path, string(filepath.Separator)) && filepath.Ext(path) != "" && !dirExists(path)
}

func dirExists(path string) bool {
	return filepath.Ext(path) == "" || isDir(path)
}

func isDir(path string) bool {
	return dirCheck(path)
}
