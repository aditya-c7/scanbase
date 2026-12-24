package reach

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
)

// File is a first-party source file.
type File struct {
	Rel   string
	Lines []string
}

var (
	reJSImport = regexp.MustCompile(`(?:require\s*\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"]|import\s*\(\s*['"]([^'"]+)['"]\s*\))`)
	rePyImport = regexp.MustCompile(`(?m)^\s*(?:import|from)\s+([A-Za-z0-9_\.]+)`)
	reGoImport = regexp.MustCompile(`"([^"]+)"`)
)

// Graph maps dependency names to the files that import them.
type Graph struct {
	Prod map[string][]string
	Dev  map[string][]string
}

// Build indexes first-party imports.
func Build(files []File) Graph {
	g := Graph{Prod: map[string][]string{}, Dev: map[string][]string{}}
	for _, f := range files {
		dev := finding.TestPath(f.Rel) || strings.Contains(filepath.ToSlash(f.Rel), "/dev/")
		ext := strings.ToLower(filepath.Ext(f.Rel))
		text := strings.Join(f.Lines, "\n")
		var names []string
		switch ext {
		case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
			for _, m := range reJSImport.FindAllStringSubmatch(text, -1) {
				for _, gname := range m[1:] {
					if gname != "" {
						names = append(names, pkgName(gname))
					}
				}
			}
		case ".py":
			for _, m := range rePyImport.FindAllStringSubmatch(text, -1) {
				names = append(names, strings.Split(m[1], ".")[0])
			}
		case ".go":
			inImport := false
			for _, line := range f.Lines {
				trim := strings.TrimSpace(line)
				if strings.HasPrefix(trim, "import (") {
					inImport = true
					continue
				}
				if inImport && trim == ")" {
					inImport = false
					continue
				}
				if inImport || strings.HasPrefix(trim, "import ") {
					if m := reGoImport.FindStringSubmatch(trim); len(m) == 2 {
						names = append(names, m[1])
					}
				}
			}
		}
		for _, name := range names {
			if name == "" || strings.HasPrefix(name, ".") {
				continue
			}
			if dev {
				g.Dev[name] = append(g.Dev[name], f.Rel)
			} else {
				g.Prod[name] = append(g.Prod[name], f.Rel)
			}
		}
	}
	return g
}

func pkgName(spec string) string {
	spec = strings.TrimPrefix(spec, "node:")
	if strings.HasPrefix(spec, "@") {
		parts := strings.Split(spec, "/")
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return spec
	}
	if i := strings.Index(spec, "/"); i >= 0 {
		return spec[:i]
	}
	return spec
}

// Tag sets reachability on dependency findings from the import graph.
func Tag(fs []finding.Finding, g Graph) {
	for i := range fs {
		if fs[i].Category != finding.CatDependency && !strings.HasPrefix(fs[i].RuleID, "osv.") {
			continue
		}
		name := depName(fs[i])
		if name == "" {
			continue
		}
		switch {
		case len(g.Prod[name]) > 0:
			fs[i].Reachability = finding.ReachReachable
			fs[i].Evidence = append(fs[i].Evidence, "imported by prod code: "+g.Prod[name][0])
		case len(g.Dev[name]) > 0 || fs[i].Dev:
			fs[i].Reachability = finding.ReachDevOnly
			fs[i].Evidence = append(fs[i].Evidence, "imported only from dev/test code or declared as a dev dependency")
		default:
			fs[i].Reachability = finding.ReachUnreachable
			fs[i].Confidence = finding.ConfidenceMedium
			fs[i].Evidence = append(fs[i].Evidence, "not imported by first-party source")
		}
	}
}

func depName(f finding.Finding) string {
	// snippet is "name version"
	fields := strings.Fields(f.Snippet)
	if len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// GroupRootCause adds a remediation grouping note onto dependency findings that share a package.
func GroupRootCause(fs []finding.Finding) {
	type agg struct {
		count int
		fixed string
	}
	by := map[string]*agg{}
	for _, f := range fs {
		if !strings.HasPrefix(f.RuleID, "osv.") {
			continue
		}
		name := depName(f)
		a := by[name]
		if a == nil {
			a = &agg{}
			by[name] = a
		}
		a.count++
		if f.FixDiff != "" {
			a.fixed = f.FixDiff
		}
	}
	for i := range fs {
		if !strings.HasPrefix(fs[i].RuleID, "osv.") {
			continue
		}
		name := depName(fs[i])
		a := by[name]
		if a == nil || a.count < 2 {
			continue
		}
		note := "root cause: upgrade " + name
		if a.fixed != "" {
			note += " to " + a.fixed + "+"
		}
		note += " resolves " + itoa(a.count) + " advisories"
		fs[i].Evidence = append(fs[i].Evidence, note)
		fs[i].Remediation = note + ". " + fs[i].Remediation
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
