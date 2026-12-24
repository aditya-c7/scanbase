package engine

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/combo"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/gitdiff"
	"github.com/aditya-c7/scanbase/internal/golang"
	"github.com/aditya-c7/scanbase/internal/osv"
	"github.com/aditya-c7/scanbase/internal/polyglot"
	"github.com/aditya-c7/scanbase/internal/reach"
	"github.com/aditya-c7/scanbase/internal/secrets"
	"github.com/aditya-c7/scanbase/internal/supply"
	"github.com/aditya-c7/scanbase/internal/surface"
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
	Live               *Progress // optional live counters
	Staged             bool      // scan and report only staged changes
	Workers            int       // parallel workers; 0 means automatic

	// Offline uses cached advisory data only and disables verification.
	Offline bool
	// VerifySecrets checks found credentials against their provider. Off by default.
	VerifySecrets bool
	Verifier      *secrets.Verifier
	OSVClient     *osv.Client
	Intel         *osv.Intel
}

// DiffSummary describes a diff-mode scan.
type DiffSummary struct {
	Base         string `json:"base"`
	MergeBase    string `json:"merge_base,omitempty"`
	Staged       bool   `json:"staged,omitempty"`
	ChangedFiles int    `json:"changed_files"`
	New          int    `json:"new"`
	Existing     int    `json:"existing"`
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
	Skipped  []SkippedFile
	Diff     *DiffSummary
	// Sources holds lines of files that have findings, for code frames.
	Sources    map[string][]string
	RepoPrefix string // scan root relative to the repository top level
}

func (o ScanOptions) note(phase string, res *ScanResult) {
	res.Phases = append(res.Phases, phase)
	o.Live.setEngine(phase)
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

	// A staged scan reads the index, not the working tree.
	origRoot := abs
	var changes *gitdiff.Changes
	if opts.Staged || opts.DiffRef != "" {
		diffRoot := abs
		if !isDir(abs) {
			diffRoot = filepath.Dir(abs)
		}
		changes, err = gitdiff.Collect(diffRoot, opts.DiffRef, opts.Staged)
		if err != nil {
			return ScanResult{}, err
		}
		if opts.Staged {
			tmp, cleanup, err := gitdiff.MaterializeIndex(diffRoot)
			if err != nil {
				return ScanResult{}, err
			}
			defer cleanup()
			if !isDir(abs) {
				tmp = filepath.Join(tmp, filepath.Base(abs))
			}
			abs = tmp
		}
	}

	skipDemo := opts.SkipDemo
	if !ShouldScanDemo(abs) && !opts.SkipDemo {
		skipDemo = true
	}
	if ShouldScanDemo(abs) {
		skipDemo = false
	}

	var result ScanResult
	opts.Live.setEngine("Discover")
	files, err := Walk(WalkOptions{Root: abs, SkipDemo: skipDemo, RespectGitignore: true, Workers: opts.Workers,
		OnSkip: func(s SkippedFile) { result.Skipped = append(result.Skipped, s) }})
	if err != nil {
		return ScanResult{}, err
	}
	if opts.Live != nil {
		opts.Live.Total.Store(int64(len(files)))
	}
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
	var matches []secrets.Match
	var goFiles []golang.SourceFile
	goOpts := golang.Options{ExtraSources: cfg.Taint.Sources, ExtraSinks: cfg.Taint.Sinks}
	fileLines := map[string][]string{}

	opts.Live.setEngine("Files")
	perFile := make([][]Finding, len(files))
	perMatch := make([][]secrets.Match, len(files))
	ignored := make([]bool, len(files))
	for i, f := range files {
		ignored[i] = cfg.IgnoredPath(f.Rel)
		if ignored[i] {
			continue
		}
		fileLines[f.Rel] = f.Lines
		fileLines[f.Path] = f.Lines
		if golang.IsGoFile(f.Path) {
			goFiles = append(goFiles, golang.SourceFile{Path: f.Path, Src: f.Content})
		}
	}
	parallel(len(files), opts.Workers, func(i int) {
		if ignored[i] {
			opts.Live.add(1, 0)
			return
		}
		f := files[i]
		var out []Finding
		if !golang.IsGoFile(f.Path) && !configOwned(f.Rel) {
			out = append(out, polyglot.Analyze(f.Path, f.Content)...)
		}
		perMatch[i] = secrets.ScanMatches(f.Path, f.Content)
		for _, m := range perMatch[i] {
			out = append(out, m.Finding)
		}
		if len(cfg.CustomRules) > 0 {
			out = append(out, ApplyCustomRules(f.Path, f.Rel, f.Content, cfg.CustomRules)...)
		}
		perFile[i] = out
		opts.Live.add(1, len(out))
	})
	for i, out := range perFile {
		findings = append(findings, out...)
		matches = append(matches, perMatch[i]...)
	}

	opts.Live.setEngine("Go AST")
	groups := golang.GroupByDir(goFiles)
	dirs := make([]string, 0, len(groups))
	for d := range groups {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	perDir := make([][]Finding, len(dirs))
	parallel(len(dirs), opts.Workers, func(i int) {
		perDir[i] = golang.AnalyzePackage(groups[dirs[i]], goOpts)
		opts.Live.add(0, len(perDir[i]))
	})
	for _, out := range perDir {
		findings = append(findings, out...)
	}
	opts.note("Go AST", &result)
	opts.note("JS/TS/Py AST", &result)
	opts.note("Secrets", &result)

	config, services := scanConfig(files, cfg, surf)
	findings = mergeConfig(findings, config)
	opts.note("CI/CD, IaC, web config", &result)

	var warnings []string
	for _, s := range result.Skipped {
		warnings = append(warnings, fmt.Sprintf("not scanned: %s (%s)", s.Path, s.Reason))
	}
	depFindings, depWarnings := scanDependencies(opts, files, cfg, reachIn, supplyIn)
	findings = append(findings, depFindings...)
	warnings = append(warnings, depWarnings...)
	opts.note("Lockfiles/OSV", &result)

	findings = append(findings, supply.Analyze(supplyIn)...)
	opts.note("Supply chain", &result)

	if opts.GitHistory {
		// History always comes from the real repository, also for staged scans.
		hist, err := scanHistory(opts, origRoot)
		if err != nil {
			warnings = append(warnings, err.Error())
		}
		var added []secrets.Match
		findings, added = mergeHistory(findings, matches, hist)
		matches = append(matches, added...)
	}
	verifySecrets(opts, matches, findings)

	relRoot := abs
	if !isDir(abs) {
		relRoot = filepath.Dir(abs)
	}
	Relativize(findings, relRoot)

	postPass(findings, fileLines, surf)
	// Disabled rules must not feed attack paths either.
	enabled := findings[:0]
	for _, f := range findings {
		if !cfg.Disabled(f.RuleID) {
			enabled = append(enabled, f)
		}
	}
	findings = enabled
	combos := combo.Find(findings, surf, services...)
	suppressInline(combos, fileLines)
	findings = append(findings, combos...)
	opts.note("Toxic combos", &result)

	postPass(findings, fileLines, surf)
	opts.note("Priority score", &result)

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

	total := len(findings)
	if changes != nil {
		findings = gitdiff.Filter(findings, changes.Lines, abs)
		warnings = append(warnings, changes.Warnings...)
	}

	if opts.Baseline != "" {
		b, err := LoadBaseline(opts.Baseline)
		if err != nil {
			return ScanResult{}, fmt.Errorf("baseline: %w", err)
		}
		findings = FilterBaseline(findings, b)
	}
	if changes != nil {
		result.Diff = &DiffSummary{Base: changes.Ref, MergeBase: changes.MergeBase, Staged: changes.Staged,
			ChangedFiles: len(changes.Lines), New: len(findings), Existing: total - len(findings)}
	}

	findings = FilterSeverity(findings, opts.MinSeverity)
	finding.SortFindings(findings)

	result.Sources = map[string][]string{}
	keep := func(file string) {
		if l, ok := fileLines[file]; ok {
			result.Sources[file] = l
		}
	}
	for _, f := range findings {
		keep(f.File)
		for _, st := range f.Trace {
			keep(st.File)
		}
	}
	if isDir(origRoot) {
		result.RepoPrefix = gitdiff.Prefix(origRoot)
	} else {
		result.RepoPrefix = gitdiff.Prefix(filepath.Dir(origRoot))
	}
	if findings == nil {
		findings = []Finding{}
	}
	result.Root = origRoot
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
		if ig, ok := finding.IgnoreFor(srcLines, f.Line, f.RuleID); ok && f.Line > 0 {
			f.Tier = finding.TierSuppressed
			f.SuppressedReason = ig.Reason
		}
		if f.Column == 0 && f.Line > 0 && f.Line <= len(srcLines) {
			if snip := strings.TrimSpace(f.Snippet); snip != "" {
				if i := strings.Index(srcLines[f.Line-1], snip); i >= 0 {
					f.Column = i + 1
				}
			}
		}
		exposed := surface.Hotspot(surf, f.File, f.Line)
		if exposed {
			f.Evidence = appendUnique(f.Evidence, "located on an unauthenticated or publicly bound entry point")
		}
		f.Priority = finding.ScorePriority(*f, exposed, f.Category == finding.CatToxic)
		if strings.HasPrefix(f.RuleID, "osv.") {
			f.Priority = finding.ScoreDependency(*f)
		}
		if f.Verification == secrets.VerifyLive {
			f.Priority = min(1000, f.Priority+100)
		}
		if f.VerifyCommand == "" {
			f.VerifyCommand = "scanbase scan " + f.File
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
