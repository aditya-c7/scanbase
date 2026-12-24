package engine

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/gitdiff"
)

// DiffKey identifies a finding across a base/head comparison. Dependency
// versions are omitted so a patch upgrade is not reported as a new CVE.
func DiffKey(f Finding) string {
	if strings.HasPrefix(f.RuleID, "osv.") || f.Category == finding.CatDependency {
		pkg := osvPackage(f)
		return strings.Join([]string{"osv", f.RuleID, pkg, filepath.ToSlash(f.File)}, "|")
	}
	snip := strings.Join(strings.Fields(f.Snippet), " ")
	// Tier is intentionally omitted: adding or keeping an inline ignore must
	// not make a pre-existing finding look new. Severity stays so a real
	// upgrade still fails the gate.
	return f.RuleID + "|" + filepath.ToSlash(f.File) + "|" + snip + "|" + f.EnclosingSymbol + "|" + string(f.Severity)
}

func findingRank(f Finding) int {
	r := f.Severity.Rank() * 10
	switch f.Tier {
	case finding.TierConfirmed, "":
		r += 3
	case finding.TierLikely:
		r += 2
	case finding.TierReview:
		r += 1
	}
	return r
}

func osvPackage(f Finding) string {
	// Title is "name@version ADVISORY"; snippet is "name version".
	if f.Snippet != "" {
		name, _, _ := strings.Cut(f.Snippet, " ")
		if name != "" {
			return name
		}
	}
	name, _, _ := strings.Cut(f.Title, "@")
	return name
}

// NewFindings returns head findings that are not present in base, as a multiset
// of DiffKey after mapping renamed paths.
func NewFindings(base, head []Finding, renames map[string]string) []Finding {
	mapped := map[string]string{}
	for old, neu := range renames {
		mapped[filepath.ToSlash(old)] = filepath.ToSlash(neu)
	}
	counts := map[string]int{}
	baseRank := map[string]int{}
	for _, f := range base {
		k := DiffKey(renameFinding(f, mapped))
		counts[k]++
		if findingRank(unsuppressed(f)) > baseRank[k] {
			baseRank[k] = findingRank(unsuppressed(f))
		}
	}
	var out []Finding
	for _, f := range head {
		k := DiffKey(f)
		if counts[k] > 0 {
			counts[k]--
			worsened := findingRank(unsuppressed(f)) > baseRank[k]
			if !worsened {
				// Same finding as base, including one that stayed or became suppressed.
				continue
			}
			if f.Tier == finding.TierSuppressed {
				f = unsuppressed(f)
			}
			out = append(out, f)
			continue
		}
		if f.Tier == finding.TierSuppressed {
			// A new sink cannot hide behind an ignore that was not on this finding in base.
			f = unsuppressed(f)
		}
		out = append(out, f)
	}
	return out
}

func unsuppressed(f Finding) Finding {
	if f.Tier != finding.TierSuppressed {
		return f
	}
	f.Tier = ""
	f.SuppressedReason = ""
	finding.AssignTier(&f)
	return f
}

func detectContentRenames(baseDir, headDir string, base, head ScanResult, renames map[string]string) {
	baseFiles := map[string]string{}
	headFiles := map[string]string{}
	for _, f := range base.Findings {
		baseFiles[filepath.ToSlash(f.File)] = f.File
	}
	for _, f := range head.Findings {
		headFiles[filepath.ToSlash(f.File)] = f.File
	}
	deleted := map[string]string{}
	for p := range baseFiles {
		if _, ok := headFiles[p]; !ok {
			if sum := fileSum(filepath.Join(baseDir, filepath.FromSlash(p))); sum != "" {
				deleted[sum] = p
			}
		}
	}
	for p := range headFiles {
		if _, ok := baseFiles[p]; ok {
			continue
		}
		if _, mapped := renames[p]; mapped {
			continue
		}
		sum := fileSum(filepath.Join(headDir, filepath.FromSlash(p)))
		if old, ok := deleted[sum]; ok {
			renames[old] = p
		}
	}
}

func fileSum(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func renameFinding(f Finding, renames map[string]string) Finding {
	if neu, ok := renames[filepath.ToSlash(f.File)]; ok {
		f.File = neu
	}
	return f
}

func scanDifferential(opts ScanOptions) (ScanResult, error) {
	root := opts.Root
	if root == "" {
		root = "."
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return ScanResult{}, err
	}
	diffRoot := abs
	if !isDir(abs) {
		diffRoot = filepath.Dir(abs)
	}
	changes, err := gitdiff.Collect(diffRoot, opts.DiffRef, opts.Staged)
	if err != nil {
		return ScanResult{}, err
	}

	baseCommit := changes.MergeBase
	if opts.Staged {
		headSHA, err := gitdiff.Git(diffRoot, "rev-parse", "HEAD")
		if err != nil {
			return ScanResult{}, err
		}
		baseCommit = strings.TrimSpace(headSHA)
	}
	if baseCommit == "" {
		baseCommit = opts.DiffRef
	}

	baseDir, baseCleanup, err := gitdiff.MaterializeTree(diffRoot, baseCommit)
	if err != nil {
		return ScanResult{}, err
	}
	defer baseCleanup()

	headRoot := abs
	var headCleanup func()
	if opts.Staged {
		tmp, cleanup, err := gitdiff.MaterializeIndex(diffRoot)
		if err != nil {
			return ScanResult{}, err
		}
		headCleanup = cleanup
		defer headCleanup()
		if !isDir(abs) {
			tmp = filepath.Join(tmp, filepath.Base(abs))
		}
		headRoot = tmp
	}

	baseCfg, err := LoadConfig(baseDir)
	if err != nil {
		// A missing config in base is the empty policy; a broken one is incomplete.
		baseCfg = Config{}
	}

	baseOpts := opts
	baseOpts.Root = baseDir
	baseOpts.DiffRef = ""
	baseOpts.Staged = false
	baseOpts.Config = &baseCfg
	baseOpts.ShowSuppressed = true
	baseOpts.GitHistory = false
	baseRes, err := scanOnce(baseOpts)
	if err != nil {
		return ScanResult{}, err
	}

	headOpts := opts
	headOpts.Root = headRoot
	headOpts.DiffRef = ""
	headOpts.Staged = false
	headOpts.Config = &baseCfg
	headOpts.ShowSuppressed = true
	headRes, err := scanOnce(headOpts)
	if err != nil {
		return ScanResult{}, err
	}

	renames := changes.Renames
	if renames == nil {
		renames = map[string]string{}
	}
	detectContentRenames(baseDir, headRoot, baseRes, headRes, renames)
	neu := NewFindings(baseRes.Findings, headRes.Findings, renames)
	if !opts.ShowSuppressed {
		kept := neu[:0]
		for _, f := range neu {
			if f.Tier == finding.TierSuppressed {
				continue
			}
			kept = append(kept, f)
		}
		neu = kept
	}
	neu = FilterSeverity(neu, opts.MinSeverity)
	finding.SortFindings(neu)

	headRes.Findings = neu
	headRes.Root = abs
	headRes.Diff = &DiffSummary{
		Base: changes.Ref, MergeBase: changes.MergeBase, Staged: changes.Staged,
		ChangedFiles: len(changes.Lines), New: len(neu), Existing: len(headRes.Findings),
	}
	headRes.Warnings = append(headRes.Warnings, changes.Warnings...)
	headRes.Incomplete = append(headRes.Incomplete, baseRes.Incomplete...)
	if changes.Incomplete {
		addIncomplete(&headRes, "git", "no merge-base with the requested ref (shallow clone?)")
	}
	if headRes.Diff != nil {
		headRes.Diff.Existing = len(baseRes.Findings)
		headRes.Diff.New = len(neu)
	}
	if isDir(abs) {
		headRes.RepoPrefix = gitdiff.Prefix(abs)
	} else {
		headRes.RepoPrefix = gitdiff.Prefix(filepath.Dir(abs))
	}
	return headRes, nil
}
