package osv

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// NormalizePyPI applies PEP 503 name normalization.
func NormalizePyPI(name string) string {
	return rePyNorm.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

var (
	rePyNorm  = regexp.MustCompile(`[-_.]+`)
	reTOMLDep = regexp.MustCompile(`\bname\s*=\s*"([^"]+)"`)
	reQuoted  = regexp.MustCompile(`"([^"]*)"`)
)

type tomlEntry struct{ table, key, value string }

// tomlBlocks is a small reader for lockfiles: it returns one entry list per
// [[package]] block, joining multi-line arrays.
func tomlBlocks(lines []string) [][]tomlEntry {
	var blocks [][]tomlEntry
	table, inPkg := "", false
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		switch {
		case t == "" || strings.HasPrefix(t, "#"):
		case t == "[[package]]":
			blocks = append(blocks, nil)
			table, inPkg = "", true
		case strings.HasPrefix(t, "[package."):
			table = strings.Trim(strings.TrimPrefix(t, "[package."), "[]")
		case strings.HasPrefix(t, "["):
			inPkg = false
		case inPkg:
			k, v, ok := strings.Cut(t, "=")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			if strings.HasPrefix(v, "[") {
				for !tomlClosed(v) && i+1 < len(lines) {
					i++
					v += " " + strings.TrimSpace(lines[i])
				}
			}
			n := len(blocks) - 1
			blocks[n] = append(blocks[n], tomlEntry{table, unq(k), v})
		}
	}
	return blocks
}

func tomlClosed(v string) bool {
	depth, inStr := 0, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '"' && (i == 0 || v[i-1] != '\\'):
			inStr = !inStr
		case inStr:
		case c == '[':
			depth++
		case c == ']':
			depth--
		}
	}
	return depth <= 0
}

type pyLock struct {
	g     depGraph
	ids   map[string]int
	wants []struct {
		from int
		name string
	}
	prod []string
	dev  []string
}

func (l *pyLock) finish(computeDev bool) []Package {
	find := func(n string) int {
		if i, ok := l.ids[NormalizePyPI(n)]; ok {
			return i
		}
		return -1
	}
	for _, w := range l.wants {
		l.g.link(w.from, find(w.name))
	}
	var prod, dev []int
	for _, n := range l.prod {
		prod = append(prod, find(n))
	}
	for _, n := range l.dev {
		dev = append(dev, find(n))
	}
	l.g.markRoots(prod, dev, computeDev)
	return l.g.packages()
}

func (l *pyLock) want(from int, name string) {
	l.wants = append(l.wants, struct {
		from int
		name string
	}{from, name})
}

func parseUVLock(f Manifest) []Package {
	l := &pyLock{ids: map[string]int{}}
	for _, b := range tomlBlocks(f.Lines) {
		p := Package{}
		var deps, devDeps []string
		root := false
		for _, e := range b {
			switch {
			case e.table == "" && e.key == "name":
				p.Name = NormalizePyPI(unq(e.value))
			case e.table == "" && e.key == "version":
				p.Version = unq(e.value)
			case e.table == "" && e.key == "source":
				root = strings.Contains(e.value, "editable") || strings.Contains(e.value, "virtual") || strings.Contains(e.value, "directory")
				if strings.Contains(e.value, "git =") || strings.Contains(e.value, "url =") {
					if m := reQuoted.FindStringSubmatch(e.value); m != nil {
						p.ResolvedURL = m[1]
					}
				}
			case e.table == "" && e.key == "sdist":
				if i := strings.Index(e.value, `hash = "`); i >= 0 {
					p.Integrity, _, _ = strings.Cut(e.value[i+8:], `"`)
				}
			case (e.table == "" && e.key == "dependencies") || e.table == "optional-dependencies":
				for _, m := range reTOMLDep.FindAllStringSubmatch(e.value, -1) {
					deps = append(deps, m[1])
				}
			case e.table == "dev-dependencies":
				for _, m := range reTOMLDep.FindAllStringSubmatch(e.value, -1) {
					devDeps = append(devDeps, m[1])
				}
			}
		}
		if root {
			l.prod = append(l.prod, deps...)
			l.dev = append(l.dev, devDeps...)
			continue
		}
		p.InstallName = p.Name
		n := l.g.add(p)
		l.ids[p.Name] = n
		for _, d := range deps {
			l.want(n, d)
		}
	}
	return l.finish(true)
}

// pyprojectRoots reads declared dependency names from a pyproject.toml.
func pyprojectRoots(f Manifest) (prod, dev []string) {
	section := ""
	inArray := false
	for _, line := range f.Lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && !inArray {
			section = strings.Trim(t, "[]")
			continue
		}
		if section == "project" {
			if strings.HasPrefix(t, "dependencies") {
				inArray = true
			}
			if inArray {
				for _, m := range reQuoted.FindAllStringSubmatch(t, -1) {
					prod = append(prod, reqName(m[1]))
				}
				if strings.HasSuffix(t, "]") {
					inArray = false
				}
			}
			continue
		}
		k, _, ok := strings.Cut(t, "=")
		if !ok || !strings.HasPrefix(section, "tool.poetry") || !strings.HasSuffix(section, "dependencies") {
			continue
		}
		k = unq(k)
		if k == "python" {
			continue
		}
		if section == "tool.poetry.dependencies" {
			prod = append(prod, k)
		} else {
			dev = append(dev, k)
		}
	}
	return prod, dev
}

func parsePoetry(f, pyproject Manifest) []Package {
	l := &pyLock{ids: map[string]int{}}
	declaredDev := false
	for _, b := range tomlBlocks(f.Lines) {
		p := Package{}
		var deps []string
		for _, e := range b {
			switch {
			case e.table == "" && e.key == "name":
				p.Name = NormalizePyPI(unq(e.value))
			case e.table == "" && e.key == "version":
				p.Version = unq(e.value)
			case e.table == "" && e.key == "category":
				declaredDev = true
				p.Dev = unq(e.value) == "dev"
			case e.table == "" && e.key == "groups":
				declaredDev = true
				p.Dev = !strings.Contains(e.value, `"main"`)
			case e.table == "" && e.key == "optional":
				p.Optional = e.value == "true"
			case e.table == "dependencies":
				deps = append(deps, e.key)
			}
		}
		p.InstallName = p.Name
		n := l.g.add(p)
		l.ids[p.Name] = n
		for _, d := range deps {
			l.want(n, d)
		}
	}
	l.prod, l.dev = pyprojectRoots(pyproject)
	return l.finish(!declaredDev)
}

func parsePipfileLock(f Manifest) []Package {
	type entry struct {
		Version string   `json:"version"`
		Hashes  []string `json:"hashes"`
		Git     string   `json:"git"`
		Ref     string   `json:"ref"`
	}
	var raw struct {
		Default map[string]entry `json:"default"`
		Develop map[string]entry `json:"develop"`
	}
	if json.Unmarshal(f.Content, &raw) != nil {
		return nil
	}
	var g depGraph
	for i, section := range []map[string]entry{raw.Default, raw.Develop} {
		for _, n := range sortedKeys(section) {
			e := section[n]
			ver := strings.TrimPrefix(e.Version, "==")
			p := Package{Name: NormalizePyPI(n), InstallName: NormalizePyPI(n), Version: ver, Dev: i == 1, ResolvedURL: e.Git}
			if ver == "" {
				p.Version = e.Ref
			}
			if len(e.Hashes) > 0 {
				p.Integrity = e.Hashes[0]
			}
			g.add(p)
		}
	}
	return g.packages()
}

// cargoRoots reads dev-only and normal dependency names from Cargo.toml.
func cargoRoots(f Manifest) (dev map[string]bool) {
	dev = map[string]bool{}
	normal := map[string]bool{}
	section := ""
	for _, line := range f.Lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.Trim(t, "[]")
			continue
		}
		k, _, ok := strings.Cut(t, "=")
		if !ok || !strings.HasSuffix(section, "dependencies") {
			continue
		}
		k, _, _ = strings.Cut(unq(k), ".")
		if strings.HasSuffix(section, "dev-dependencies") {
			dev[k] = true
		} else {
			normal[k] = true
		}
	}
	for k := range normal {
		delete(dev, k)
	}
	return dev
}

func parseCargoLock(f, cargoToml Manifest) []Package {
	var g depGraph
	ids := map[string]int{}
	byName := map[string]int{}
	type want struct {
		from int
		spec string
	}
	var wants []want
	var rootDeps []string
	for _, b := range tomlBlocks(f.Lines) {
		p := Package{}
		source := ""
		var deps []string
		for _, e := range b {
			switch e.key {
			case "name":
				p.Name = unq(e.value)
			case "version":
				p.Version = unq(e.value)
			case "source":
				source = unq(e.value)
			case "checksum":
				p.Integrity = unq(e.value)
			case "dependencies":
				for _, m := range reQuoted.FindAllStringSubmatch(e.value, -1) {
					deps = append(deps, m[1])
				}
			}
		}
		if source == "" { // workspace member
			rootDeps = append(rootDeps, deps...)
			continue
		}
		if strings.HasPrefix(source, "git+") {
			p.ResolvedURL = source
		}
		p.InstallName = p.Name
		n := g.add(p)
		ids[p.Name+" "+p.Version] = n
		byName[p.Name] = n
		for _, d := range deps {
			wants = append(wants, want{n, d})
		}
	}
	find := func(spec string) int {
		fl := strings.Fields(spec)
		if len(fl) > 1 {
			if i, ok := ids[fl[0]+" "+fl[1]]; ok {
				return i
			}
		}
		if len(fl) > 0 {
			if i, ok := byName[fl[0]]; ok {
				return i
			}
		}
		return -1
	}
	for _, w := range wants {
		g.link(w.from, find(w.spec))
	}
	devNames := cargoRoots(cargoToml)
	var prod, dev []int
	for _, d := range rootDeps {
		name, _, _ := strings.Cut(d, " ")
		if devNames[name] {
			dev = append(dev, find(d))
		} else {
			prod = append(prod, find(d))
		}
	}
	g.markRoots(prod, dev, true)
	return g.packages()
}

var (
	reGemName  = regexp.MustCompile(`^\s*gem\s+['"]([^'"]+)['"](.*)`)
	reGemGroup = regexp.MustCompile(`^\s*group\s+(.*?)\s+do\b`)
)

func gemDevNames(f Manifest) map[string]bool {
	out := map[string]bool{}
	nonProd := func(s string) bool {
		return (strings.Contains(s, "development") || strings.Contains(s, "test")) && !strings.Contains(s, "production")
	}
	inDev, depth := false, 0
	for _, line := range f.Lines {
		if m := reGemGroup.FindStringSubmatch(line); m != nil {
			inDev, depth = nonProd(m[1]), depth+1
			continue
		}
		if strings.TrimSpace(line) == "end" && depth > 0 {
			depth--
			inDev = false
			continue
		}
		if m := reGemName.FindStringSubmatch(line); m != nil {
			if inDev || (strings.Contains(m[2], "group") && nonProd(m[2])) {
				out[m[1]] = true
			}
		}
	}
	return out
}

func parseGemfileLock(f, gemfile Manifest) []Package {
	var g depGraph
	ids := map[string]int{}
	type want struct {
		from int
		name string
	}
	var wants []want
	var direct []string
	section, remote, cur := "", "", -1
	for _, line := range f.Lines {
		if line == "" {
			continue
		}
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(line, " ") {
			section, cur, remote = t, -1, ""
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if section == "DEPENDENCIES" {
			n, _, _ := strings.Cut(t, " ")
			direct = append(direct, strings.TrimSuffix(n, "!"))
			continue
		}
		if section != "GEM" && section != "GIT" && section != "PATH" {
			continue
		}
		if strings.HasPrefix(t, "remote:") {
			remote = strings.TrimSpace(strings.TrimPrefix(t, "remote:"))
			continue
		}
		name, rest, _ := strings.Cut(t, " ")
		switch indent {
		case 4:
			ver := strings.Trim(rest, "()")
			ver, _, _ = strings.Cut(ver, "-") // platform suffix
			p := Package{Name: name, InstallName: name, Version: ver, Local: section == "PATH"}
			if section == "GIT" {
				p.ResolvedURL = remote
			}
			if i, ok := ids[name]; ok {
				cur = i
				continue
			}
			cur = g.add(p)
			ids[name] = cur
		case 6:
			if cur >= 0 {
				wants = append(wants, want{cur, name})
			}
		}
	}
	find := func(n string) int {
		if i, ok := ids[n]; ok {
			return i
		}
		return -1
	}
	for _, w := range wants {
		g.link(w.from, find(w.name))
	}
	devNames := gemDevNames(gemfile)
	var prod, dev []int
	for _, n := range direct {
		if devNames[n] {
			dev = append(dev, find(n))
		} else {
			prod = append(prod, find(n))
		}
	}
	g.markRoots(prod, dev, true)
	return g.packages()
}

func parseGoMod(f Manifest) []Package {
	var g depGraph
	inRequire := false
	for _, line := range f.Lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "require (") {
			inRequire = true
			continue
		}
		if inRequire && trim == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(trim, "require ") {
			trim = strings.TrimPrefix(trim, "require ")
		} else if !inRequire {
			continue
		}
		fields := strings.Fields(trim)
		if len(fields) < 2 || strings.HasPrefix(trim, "//") {
			continue
		}
		g.add(Package{Name: fields[0], InstallName: fields[0], Version: fields[1], Ecosystem: "Go", File: f.Rel,
			Direct: !strings.Contains(trim, "// indirect")})
	}
	return g.packages()
}

// parseGoSum keeps, per module, the highest version whose source hash is recorded.
func parseGoSum(f Manifest) []Package {
	best := map[string]Package{}
	for _, line := range f.Lines {
		fl := strings.Fields(line)
		if len(fl) != 3 || strings.HasSuffix(fl[1], "/go.mod") {
			continue
		}
		if cur, ok := best[fl[0]]; !ok || CompareVersions(fl[1], cur.Version) > 0 {
			best[fl[0]] = Package{Name: fl[0], InstallName: fl[0], Version: fl[1], Integrity: fl[2], Ecosystem: "Go", File: f.Rel}
		}
	}
	var g depGraph
	for _, n := range sortedKeys(best) {
		g.add(best[n])
	}
	return g.packages()
}

func parsePackageJSON(f Manifest) []Package {
	var raw packageJSON
	if err := json.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	var out []Package
	add := func(m map[string]string, dev bool) {
		for _, name := range sortedKeys(m) {
			spec := m[name]
			if strings.Contains(spec, ":") || strings.Contains(spec, "/") {
				continue // git, file, workspace, url and alias specs are not registry versions
			}
			ver := strings.TrimLeft(spec, "^~>=<v ")
			ver, _, _ = strings.Cut(ver, " ")
			out = append(out, Package{Name: name, InstallName: name, Version: ver, Ecosystem: "npm", File: f.Rel, Dev: dev})
		}
	}
	add(raw.Dependencies, false)
	add(raw.DevDependencies, true)
	return out
}

var reReq = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(===|==|>=|<=|~=|!=|>|<)\s*([^,\s]+))?`)

func reqName(s string) string {
	if m := reReq.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
		return NormalizePyPI(m[1])
	}
	return ""
}

func parseRequirements(f Manifest) []Package {
	var out []Package
	for _, line := range f.Lines {
		line, _, _ = strings.Cut(line, " #")
		line, _, _ = strings.Cut(line, ";")
		line, _, _ = strings.Cut(line, " --")
		trim := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(line), "\\"))
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "-") || strings.Contains(trim, "://") {
			continue
		}
		m := reReq.FindStringSubmatch(trim)
		if m == nil {
			continue
		}
		name := NormalizePyPI(m[1])
		ver := m[3]
		out = append(out, Package{Name: name, InstallName: name, Version: ver, Ecosystem: "PyPI", File: f.Rel,
			Unresolved: ver == "" || (m[2] != "==" && m[2] != "===") || strings.Contains(ver, "*")})
	}
	return out
}

// parseRequirementsTree follows "-r other.txt" includes inside the scanned tree.
func parseRequirementsTree(proj project, rel string, seen map[string]bool) []Package {
	f, ok := proj[rel]
	if !ok || seen[rel] {
		return nil
	}
	seen[rel] = true
	out := parseRequirements(f)
	for _, line := range f.Lines {
		fl := strings.Fields(line)
		if len(fl) == 2 && (fl[0] == "-r" || fl[0] == "--requirement") {
			inc := path.Join(path.Dir(rel), fl[1])
			if path.Base(inc) != "requirements.txt" {
				out = append(out, parseRequirementsTree(proj, inc, seen)...)
			}
		}
	}
	return out
}
