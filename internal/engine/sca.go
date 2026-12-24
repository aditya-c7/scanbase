package engine

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/gitdiff"
	"github.com/aditya-c7/scanbase/internal/osv"
	"github.com/aditya-c7/scanbase/internal/reach"
	"github.com/aditya-c7/scanbase/internal/secrets"
	"github.com/aditya-c7/scanbase/internal/supply"
)

// Inventory walks root and returns the dependency inventory, without network.
func Inventory(root string) (osv.Inventory, error) {
	files, err := Walk(WalkOptions{Root: root, SkipDemo: !ShouldScanDemo(root), RespectGitignore: true})
	if err != nil {
		return osv.Inventory{}, err
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		return osv.Inventory{}, err
	}
	var mans []osv.Manifest
	for _, f := range files {
		if !cfg.IgnoredPath(f.Rel) {
			mans = append(mans, osv.Manifest{Path: f.Path, Rel: f.Rel, Content: f.Content, Lines: f.Lines})
		}
	}
	return osv.ResolveInventory(mans), nil
}

// scanDependencies runs lockfile checks, the optional OSV audit with EPSS and
// KEV enrichment, and reachability.
func scanDependencies(opts ScanOptions, files []File, cfg Config, reachIn []reach.File, supplyIn []supply.File) ([]Finding, []string, []Incomplete) {
	var mans []osv.Manifest
	for _, f := range files {
		if !cfg.IgnoredPath(f.Rel) {
			mans = append(mans, osv.Manifest{Path: f.Path, Rel: f.Rel, Content: f.Content, Lines: f.Lines})
		}
	}
	inv := osv.ResolveInventory(mans)
	var findings []Finding
	var warnings []string
	var incomplete []Incomplete
	for _, e := range inv.ParseErrors {
		incomplete = append(incomplete, Incomplete{Component: "lockfile", Reason: e})
	}
	for _, d := range inv.Drifts {
		findings = append(findings, supply.DriftFindings(d))
	}
	findings = append(findings, supply.CheckInventory(inv, supplyIn)...)
	if !opts.OSV {
		return findings, nil, incomplete
	}
	client := opts.OSVClient
	if client == nil {
		client = osv.NewClient()
		client.CacheDir = osv.DefaultCacheDir()
	}
	client.Offline = client.Offline || opts.Offline
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	vulns, err := client.Audit(ctx, inv.Packages)
	if err != nil {
		warnings = append(warnings, err.Error())
		if client.CacheMiss || (!client.Offline && err != nil && len(vulns) == 0 && len(inv.Packages) > 0) {
			incomplete = append(incomplete, Incomplete{Component: "osv", Reason: err.Error()})
		}
	}
	intel := opts.Intel
	if intel == nil {
		intel = osv.NewIntel()
	}
	intel.Offline = intel.Offline || opts.Offline
	ictx, icancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer icancel()
	warnings = append(warnings, intel.Enrich(ictx, vulns)...)
	reach.TagWithInventory(vulns, reach.Build(reachIn), inv.Packages)
	reach.GroupRootCause(vulns)
	return append(findings, vulns...), warnings, incomplete
}

// scanHistory scans git history and marks secrets that are still in the tree.
func scanHistory(opts ScanOptions, abs string) ([]secrets.Match, error) {
	root := abs
	if !isDir(abs) {
		root = filepath.Dir(abs)
	}
	depth := opts.GitHistoryDepth
	if depth < 0 {
		depth = 200
	}
	return gitdiff.HistoryMatches(root, depth)
}

// verifySecrets runs the opt-in live check and records results by secret value.
func verifySecrets(opts ScanOptions, matches []secrets.Match, findings []Finding) {
	if !opts.VerifySecrets || opts.Offline {
		return
	}
	v := opts.Verifier
	if v == nil {
		v = secrets.NewVerifier()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	results := v.Verify(ctx, matches)
	byLoc := map[string]string{}
	for _, m := range matches {
		if r, ok := results[m.Value]; ok {
			byLoc[locKey(m.Finding)] = r
		}
	}
	for i := range findings {
		f := &findings[i]
		if f.Category == finding.CatSecret && f.Tier != finding.TierReview && f.Tier != finding.TierSuppressed {
			if r, ok := byLoc[locKey(*f)]; ok {
				secrets.Apply(f, r)
			}
		}
	}
}

func locKey(f Finding) string {
	return strings.Join([]string{f.RuleID, filepath.Base(f.File), f.Snippet}, "|")
}

// mergeHistory reports each secret once: a value still in the working tree is
// annotated there, and only the others come back as history findings.
func mergeHistory(findings []Finding, tree, hist []secrets.Match) ([]Finding, []secrets.Match) {
	current := map[string]secrets.Match{}
	for _, m := range tree {
		current[m.Value] = m
	}
	var added []secrets.Match
	for _, h := range hist {
		cur, ok := current[h.Value]
		if !ok {
			findings = append(findings, h.Finding)
			added = append(added, h)
			continue
		}
		for i := range findings {
			f := &findings[i]
			if f.Category == finding.CatSecret && f.SecretStatus == "" && f.Line == cur.Finding.Line && f.File == cur.Finding.File && f.RuleID == cur.Finding.RuleID {
				f.SecretStatus = "active"
				f.FirstSeen = h.Finding.FirstSeen
				f.Evidence = append(f.Evidence, "also in git history since commit "+h.Finding.FirstSeen)
			}
		}
	}
	return findings, added
}
