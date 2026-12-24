package supply

import (
	"encoding/json"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/osv"
)

const driftListed = 10

// DriftFindings turns one grouped lockfile disagreement into a single hygiene finding.
func DriftFindings(d osv.Drift) finding.Finding {
	a, b := path.Base(d.FileA), path.Base(d.FileB)
	var lines []string
	direct, devOnly := 0, 0
	for _, it := range d.Items {
		if it.Direct {
			direct++
		}
		if it.Dev {
			devOnly++
		}
	}
	items := append([]osv.DriftItem(nil), d.Items...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].Direct && !items[j].Direct })
	for i, it := range items {
		if i == driftListed {
			lines = append(lines, "and "+strconv.Itoa(len(items)-driftListed)+" more")
			break
		}
		lines = append(lines, it.Name+": "+strings.Join(it.VersionsA, "/")+" vs "+strings.Join(it.VersionsB, "/"))
	}
	sev := finding.SeverityLow
	if direct > 0 {
		sev = finding.SeverityMedium
	}
	evidence := []string{
		strconv.Itoa(direct) + " direct and " + strconv.Itoa(len(d.Items)-direct) + " transitive packages differ (" + strconv.Itoa(devOnly) + " dev only)",
	}
	if d.PlatformOnly > 0 {
		evidence = append(evidence, strconv.Itoa(d.PlatformOnly)+" platform specific optional binaries also differ and are ignored")
	}
	evidence = append(evidence, lines...)
	noun := " packages"
	if len(d.Items) == 1 {
		noun = " package"
	}
	return finding.Finding{
		RuleID: "supply.lockfile-drift", Title: a + " and " + b + " disagree on " + strconv.Itoa(len(d.Items)) + noun,
		Description: "Two lockfiles of the same project resolve different versions, so installs depend on the package manager used.",
		Severity:    sev, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply, Tier: finding.TierReview,
		CWE: "CWE-1104", File: d.FileA, Line: 1, Snippet: strings.Join(lines, "; "), Evidence: evidence,
		Remediation: "Keep one lockfile, or regenerate both from the same manifest.",
	}
}

func integrityAlg(s string) string {
	for _, sep := range []string{"-", ":"} {
		if a, _, ok := strings.Cut(s, sep); ok {
			return a
		}
	}
	return ""
}

var defaultRegistries = map[string]bool{
	"registry.npmjs.org": true, "registry.yarnpkg.com": true, "registry.npmjs.com": true,
}

// tarballName extracts the package name from a registry tarball URL path.
func tarballName(u *url.URL) string {
	before, _, ok := strings.Cut(u.Path, "/-/")
	if !ok {
		return ""
	}
	parts := strings.Split(strings.Trim(before, "/"), "/")
	last := parts[len(parts)-1]
	if len(parts) >= 2 && strings.HasPrefix(parts[len(parts)-2], "@") {
		return parts[len(parts)-2] + "/" + last
	}
	return last
}

// CheckInventory reports tampering signals in parsed lockfiles: integrity
// mismatches, unexpected registries and tarballs that belong to another package.
// files provides .npmrc registry configuration.
func CheckInventory(inv osv.Inventory, files []File) []finding.Finding {
	allowed := map[string]bool{}
	for h := range defaultRegistries {
		allowed[h] = true
	}
	for _, f := range files {
		if path.Base(filepath.ToSlash(f.Rel)) != ".npmrc" {
			continue
		}
		for _, line := range f.Lines {
			if k, v, ok := strings.Cut(line, "="); ok && strings.HasSuffix(strings.TrimSpace(k), "registry") {
				if u, err := url.Parse(strings.TrimSpace(v)); err == nil && u.Scheme == "https" {
					allowed[u.Host] = true
				}
			}
		}
	}
	var fs []finding.Finding
	mk := func(rule, title, desc string, sev finding.Severity, conf finding.Confidence, file, snippet, rem string, ev ...string) {
		fs = append(fs, finding.Finding{RuleID: rule, Title: title, Description: desc, Severity: sev, Confidence: conf,
			Category: finding.CatSupply, CWE: "CWE-494", File: file, Line: 1, Snippet: snippet, Evidence: ev, Remediation: rem})
	}
	type seen struct{ integrity, lockfile string }
	first := map[string]seen{}
	reported := map[string]bool{}
	hosts := map[string][]string{} // file|host -> packages
	for _, p := range inv.Locked {
		if p.Ecosystem == "npm" && p.Integrity != "" && integrityAlg(p.Integrity) != "" {
			k := p.LockDir + "|" + p.Key() + "|" + integrityAlg(p.Integrity)
			prev, ok := first[k]
			switch {
			case !ok:
				first[k] = seen{p.Integrity, p.Lockfile}
			case prev.integrity != p.Integrity && !reported[k]:
				reported[k] = true
				mk("supply.integrity-mismatch", "integrity hash mismatch for "+p.Key(),
					"Two lockfiles record different content hashes for the same name and version, which can mean a tampered or substituted tarball.",
					finding.SeverityHigh, finding.ConfidenceHigh, p.File, p.Key(), "Verify the tarball against the registry and regenerate the lockfiles.",
					prev.lockfile+": "+prev.integrity, p.Lockfile+": "+p.Integrity)
			}
		}
		if p.Ecosystem != "npm" {
			continue
		}
		u, err := url.Parse(p.ResolvedURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		k := p.File + "|" + p.ResolvedURL
		if reported[k] {
			continue
		}
		reported[k] = true
		if u.Scheme == "http" {
			mk("supply.untrusted-registry", "package fetched over plain http: "+p.Key(),
				"An http tarball can be replaced in transit.", finding.SeverityHigh, finding.ConfidenceHigh, p.File, p.ResolvedURL,
				"Resolve the package over https and regenerate the lockfile.", "resolved "+p.ResolvedURL)
			continue
		}
		if !allowed[u.Host] {
			hk := p.File + "|" + u.Host
			hosts[hk] = append(hosts[hk], p.Key())
			continue
		}
		if got := tarballName(u); got != "" && got != p.Name && got != p.InstallName {
			mk("supply.resolved-name-mismatch", "lockfile entry "+p.Name+" resolves to "+got,
				"The tarball URL belongs to a different package than the entry name, a sign of lockfile tampering.",
				finding.SeverityHigh, finding.ConfidenceHigh, p.File, p.Key()+" "+p.ResolvedURL,
				"Regenerate the lockfile and review who changed this entry.", "resolved "+p.ResolvedURL)
		}
	}
	keys := make([]string, 0, len(hosts))
	for k := range hosts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		file, host, _ := strings.Cut(k, "|")
		pk := hosts[k]
		sort.Strings(pk)
		mk("supply.untrusted-registry", "packages resolved from unexpected registry "+host,
			"The lockfile fetches packages from a host that is neither a public registry nor configured in .npmrc.",
			finding.SeverityMedium, finding.ConfidenceMedium, file, host, "Confirm the registry, or configure it in .npmrc.",
			strconv.Itoa(len(pk))+" packages, for example "+pk[0])
	}
	return append(fs, checkDependencyScripts(inv, files)...)
}

var knownNative = map[string]bool{
	"esbuild": true, "fsevents": true, "better-sqlite3": true, "sharp": true, "bcrypt": true, "node-sass": true,
	"sass-embedded": true, "puppeteer": true, "canvas": true, "sqlite3": true, "protobufjs": true, "core-js": true,
	"core-js-pure": true, "@swc/core": true, "@parcel/watcher": true, "cypress": true, "electron": true, "prisma": true,
	"@prisma/client": true, "@prisma/engines": true, "msgpackr-extract": true, "bufferutil": true, "utf-8-validate": true,
	"unrs-resolver": true, "workerd": true, "@sentry/cli": true, "lmdb": true, "keytar": true, "node-pty": true,
}

// checkDependencyScripts judges dependency install scripts by their content when
// node_modules is already present, and otherwise summarizes unknown ones once.
func checkDependencyScripts(inv osv.Inventory, files []File) []finding.Finding {
	disk := map[string]string{} // lockfile rel -> directory on disk
	for _, f := range files {
		disk[filepath.ToSlash(f.Rel)] = filepath.Dir(f.Path)
	}
	var fs []finding.Finding
	unknown := map[string][]string{}
	done := map[string]bool{}
	for _, p := range inv.Locked {
		if !p.HasInstallScript || done[p.File+"|"+p.Key()] {
			continue
		}
		done[p.File+"|"+p.Key()] = true
		var scripts map[string]string
		dir, ok := disk[filepath.ToSlash(p.File)]
		if ok && strings.HasPrefix(p.InstallPath, "node_modules/") && !strings.Contains(p.InstallPath, "..") {
			var pj struct {
				Scripts map[string]string `json:"scripts"`
			}
			if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p.InstallPath), "package.json")); err == nil && json.Unmarshal(b, &pj) == nil {
				scripts = pj.Scripts
			}
		}
		flagged := false
		for _, hook := range []string{"preinstall", "install", "postinstall"} {
			sev, why := judgeScript(scripts[hook])
			if why == "" {
				continue
			}
			flagged = true
			fs = append(fs, finding.Finding{
				RuleID: "supply.install-script", Title: "suspicious " + hook + " script in " + p.Name,
				Description: "A dependency install script downloads, decodes or executes code.",
				Severity:    sev, Confidence: finding.ConfidenceHigh, Category: finding.CatSupply, CWE: "CWE-506",
				File: p.File, Line: 1, Snippet: p.Key() + ": " + trimSnippet(scripts[hook]),
				Evidence: []string{why}, Remediation: "Remove the dependency or pin a reviewed version.",
			})
		}
		if ok, _, target := typosquat(p.Name, "npm"); ok && !flagged {
			fs = append(fs, finding.Finding{
				RuleID: "supply.install-script", Title: "install script on look-alike package " + p.Name,
				Description: "A package imitating a popular name runs code at install time.",
				Severity:    finding.SeverityHigh, Confidence: finding.ConfidenceMedium, Category: finding.CatSupply, CWE: "CWE-506",
				File: p.File, Line: 1, Snippet: p.Key(), Evidence: []string{"name resembles " + target},
				Remediation: "Confirm the package name is intentional.",
			})
			continue
		}
		if !flagged && scripts == nil && !knownNative[p.Name] {
			unknown[p.File] = append(unknown[p.File], p.Key())
		}
	}
	var lockfiles []string
	for f := range unknown {
		lockfiles = append(lockfiles, f)
	}
	sort.Strings(lockfiles)
	for _, f := range lockfiles {
		pk := unknown[f]
		sort.Strings(pk)
		fs = append(fs, finding.Finding{
			RuleID: "supply.install-script", Title: strconv.Itoa(len(pk)) + " dependencies run install scripts",
			Description: "These packages execute code at install time and their scripts were not available to inspect.",
			Severity:    finding.SeverityLow, Confidence: finding.ConfidenceLow, Category: finding.CatSupply, Tier: finding.TierReview,
			CWE: "CWE-506", File: f, Line: 1, Snippet: strings.Join(pk, ", "),
			Evidence: []string{"hasInstallScript: " + strings.Join(pk, ", ")}, Remediation: "Review the scripts or install with --ignore-scripts.",
		})
	}
	return fs
}
