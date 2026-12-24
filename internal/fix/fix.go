// Package fix builds and applies deterministic, verifiable autofixes.
package fix

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/finding"
)

// Applicability says whether a patch can be applied without review.
type Applicability string

// Patch applicability levels.
const (
	Safe   Applicability = "safe"
	Unsafe Applicability = "unsafe"
)

// Edit replaces the bytes [Start,End), which must equal Old, with New.
type Edit struct {
	Start, End int
	Old, New   string
}

// Patch is a fix for one finding.
type Patch struct {
	RuleID        string
	Fingerprint   string
	File          string
	Line          int
	Applicability Applicability
	Note          string
	Edits         []Edit
}

// FileChange is every accepted patch for one file.
type FileChange struct {
	Rel     string
	Path    string
	Before  []byte
	After   []byte
	Patches []Patch
}

// Diff is the unified diff of the change, with secrets masked.
func (c FileChange) Diff() string {
	return codeframe.Redact(Unified(c.Rel, string(c.Before), string(c.After)))
}

// Manual is a finding that needs a person.
type Manual struct {
	RuleID, File, Title, Guidance string
	Line                          int
}

// Plan is the outcome of Build.
type Plan struct {
	Files   []FileChange
	Manual  []Manual
	Held    []Patch // unsafe patches not included
	Skipped []string
}

// Patches counts accepted patches.
func (p *Plan) Patches() int {
	n := 0
	for _, f := range p.Files {
		n += len(f.Patches)
	}
	return n
}

// Options selects patches.
type Options struct {
	Unsafe      bool
	Rules       []string
	Fingerprint string
	// Files are scan-root relative paths that fixers may inspect even without a
	// finding (workflow permissions, target=_blank).
	Files []string
}

func (o Options) wants(rule, fp string) bool {
	if o.Fingerprint != "" && (fp == "" || !strings.HasPrefix(fp, o.Fingerprint)) {
		return false
	}
	if len(o.Rules) == 0 {
		return true
	}
	for _, r := range o.Rules {
		if r == rule {
			return true
		}
	}
	return false
}

// resolve returns the path of rel inside root, refusing escapes and symlinks.
func resolve(root, rel string) (string, error) {
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", fmt.Errorf("outside scan root")
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	if real != filepath.Join(realRoot, filepath.FromSlash(rel)) {
		return "", fmt.Errorf("symlinked path")
	}
	return p, nil
}

// Build plans fixes for the reported findings under root. It writes nothing.
func Build(root string, fs []finding.Finding, o Options) (*Plan, error) {
	if st, err := os.Stat(root); err != nil {
		return nil, err
	} else if !st.IsDir() {
		root = filepath.Dir(root)
	}
	byFile := map[string][]finding.Finding{}
	rels := map[string]bool{}
	for _, f := range fs {
		if f.Tier == finding.TierSuppressed || strings.HasPrefix(f.RuleID, "secret.history.") {
			continue
		}
		rel := filepath.ToSlash(f.File)
		byFile[rel] = append(byFile[rel], f)
		rels[rel] = true
	}
	for _, f := range o.Files {
		rels[filepath.ToSlash(f)] = true
	}
	order := make([]string, 0, len(rels))
	for r := range rels {
		order = append(order, r)
	}
	sort.Strings(order)

	plan := &Plan{}
	fixed := map[string]bool{}
	for _, rel := range order {
		p, err := resolve(root, rel)
		if err != nil {
			continue
		}
		data, err := finding.ReadFileLimited(p, 5<<20)
		if err != nil || finding.IsBinary(data) {
			continue
		}
		cands := candidates(rel, data)
		if len(cands) == 0 {
			continue
		}
		lines := finding.Lines(data)
		var patches []Patch
		for _, c := range cands {
			patch := Patch{RuleID: c.rule, File: rel, Line: c.line, Applicability: c.applicability, Note: c.note, Edits: c.edits}
			var matched []finding.Finding
			for _, f := range byFile[rel] {
				if c.match.MatchString(f.RuleID) && (f.Line <= 1 || c.rule == "docker.missing-user" || c.rule == "gha.permissions-missing" || (f.Line >= c.line-2 && f.Line <= c.endLine+2)) {
					matched = append(matched, f)
				}
			}
			if len(matched) > 0 {
				patch.RuleID, patch.Fingerprint = matched[0].RuleID, matched[0].Fingerprint
			} else if !c.standalone || !inList(o.Files, rel) {
				continue
			}
			if _, ok := finding.IgnoreFor(lines, c.line, patch.RuleID); ok {
				continue
			}
			if !o.wants(patch.RuleID, patch.Fingerprint) {
				continue
			}
			for _, f := range matched {
				fixed[f.Key()] = true
			}
			if patch.Applicability != Safe && !o.Unsafe {
				plan.Held = append(plan.Held, patch)
				continue
			}
			patches = append(patches, patch)
		}
		if len(patches) == 0 {
			continue
		}
		after, kept, skipped := apply(data, patches)
		plan.Skipped = append(plan.Skipped, skipped...)
		if len(kept) == 0 || bytes.Equal(after, data) {
			continue
		}
		if err := validate(rel, data); err != nil {
			plan.Skipped = append(plan.Skipped, rel+": skipped, the file does not parse")
			continue
		}
		if strings.HasSuffix(rel, ".go") {
			// Keep gofmt'd files gofmt'd.
			if f, err := format.Source(data); err == nil && bytes.Equal(f, data) {
				if f, err := format.Source(after); err == nil {
					after = f
				}
			}
		}
		if err := validate(rel, after); err != nil {
			plan.Skipped = append(plan.Skipped, rel+": skipped, validation failed: "+err.Error())
			continue
		}
		plan.Files = append(plan.Files, FileChange{Rel: rel, Path: p, Before: data, After: after, Patches: kept})
	}
	for _, f := range fs {
		if fixed[f.Key()] || f.Tier == finding.TierSuppressed {
			continue
		}
		plan.Manual = append(plan.Manual, Manual{RuleID: f.RuleID, File: f.File, Line: f.Line, Title: codeframe.Redact(f.Title), Guidance: codeframe.Redact(codeframe.HowToFix(f))})
	}
	return plan, nil
}

func inList(list []string, s string) bool {
	for _, v := range list {
		if filepath.ToSlash(v) == s {
			return true
		}
	}
	return false
}

// apply verifies every edit against data, drops stale or overlapping patches and
// applies the rest back to front.
func apply(data []byte, patches []Patch) ([]byte, []Patch, []string) {
	var kept []Patch
	var all []Edit
	var skipped []string
next:
	for _, p := range patches {
		for _, e := range p.Edits {
			if e.Start < 0 || e.End < e.Start || e.End > len(data) || string(data[e.Start:e.End]) != e.Old {
				skipped = append(skipped, fmt.Sprintf("%s:%d %s: skipped, source changed", p.File, p.Line, p.RuleID))
				continue next
			}
			for _, o := range all {
				if e.Start < o.End && o.Start < e.End || e.Start == o.Start {
					skipped = append(skipped, fmt.Sprintf("%s:%d %s: skipped, overlaps another fix", p.File, p.Line, p.RuleID))
					continue next
				}
			}
		}
		all = append(all, p.Edits...)
		kept = append(kept, p)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Start > all[j].Start })
	out := append([]byte(nil), data...)
	for _, e := range all {
		out = append(out[:e.Start], append([]byte(e.New), out[e.End:]...)...)
	}
	return out, kept, skipped
}

// Apply writes the planned changes. A file that changed since Build, or that
// fails to parse after writing, is left as it was.
func (p *Plan) Apply(root string, backup bool) (applied []string, skipped []string, err error) {
	if st, e := os.Stat(root); e == nil && !st.IsDir() {
		root = filepath.Dir(root)
	}
	stamp := time.Now().Format("20060102-150405.000000000")
	for _, c := range p.Files {
		path, e := resolve(root, c.Rel)
		if e != nil {
			skipped = append(skipped, c.Rel+": "+e.Error())
			continue
		}
		cur, e := os.ReadFile(path)
		if e != nil || !bytes.Equal(cur, c.Before) {
			skipped = append(skipped, c.Rel+": changed since the preview")
			continue
		}
		info, e := os.Stat(path)
		if e != nil {
			return applied, skipped, e
		}
		if backup {
			dir := filepath.Join(root, ".scanbase-backup")
			dst := filepath.Join(dir, stamp, filepath.FromSlash(c.Rel))
			if e := os.MkdirAll(filepath.Dir(dst), 0o700); e != nil {
				return applied, skipped, e
			}
			// Backups can hold the insecure originals; keep them out of git.
			if e := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*\n"), 0o600); e != nil {
				return applied, skipped, e
			}
			if e := os.WriteFile(dst, cur, 0o600); e != nil {
				return applied, skipped, e
			}
		}
		if e := writeAtomic(path, c.After, info.Mode().Perm()); e != nil {
			return applied, skipped, e
		}
		got, e := os.ReadFile(path)
		if e != nil || validate(c.Rel, got) != nil {
			if rerr := writeAtomic(path, c.Before, info.Mode().Perm()); rerr != nil {
				return applied, skipped, rerr
			}
			skipped = append(skipped, c.Rel+": rolled back, validation failed")
			continue
		}
		applied = append(applied, c.Rel)
	}
	return applied, skipped, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".scanbase-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), mode)
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Render describes a plan for the terminal.
func (p *Plan) Render(manualLimit int) string {
	var b strings.Builder
	for _, c := range p.Files {
		for _, pt := range c.Patches {
			fmt.Fprintf(&b, "[%s] %s  %s:%d", pt.Applicability, pt.RuleID, pt.File, pt.Line)
			if pt.Note != "" {
				fmt.Fprintf(&b, "  (note: %s)", pt.Note)
			}
			b.WriteByte('\n')
		}
		b.WriteString(c.Diff() + "\n")
	}
	for _, h := range p.Held {
		fmt.Fprintf(&b, "[unsafe, not included] %s  %s:%d  %s (--unsafe to preview)\n", h.RuleID, h.File, h.Line, h.Note)
	}
	for _, s := range p.Skipped {
		b.WriteString(s + "\n")
	}
	if len(p.Manual) > 0 {
		fmt.Fprintf(&b, "\n%d findings need a manual fix:\n", len(p.Manual))
		for i, m := range p.Manual {
			if manualLimit > 0 && i == manualLimit {
				fmt.Fprintf(&b, "  ... %d more (scanbase explain <rule>)\n", len(p.Manual)-i)
				break
			}
			fmt.Fprintf(&b, "  %s  %s:%d\n      %s\n", m.RuleID, m.File, m.Line, m.Guidance)
		}
	}
	fmt.Fprintf(&b, "\n%d fixes in %d files\n", p.Patches(), len(p.Files))
	return codeframe.Clean(b.String())
}
