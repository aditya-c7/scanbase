package osv

import (
	"encoding/json"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Inventory is the deterministic dependency inventory of a source tree.
type Inventory struct {
	// Packages is one inventory per (directory, ecosystem), taken from the primary lockfile.
	Packages []Package
	// Locked holds every entry of every lockfile, used for drift and tamper checks.
	Locked []Package
	// Drifts holds at most one grouped disagreement per lockfile pair.
	Drifts []Drift
	// ParseErrors lists lockfiles that could not be parsed.
	ParseErrors []string
}

// Drift is a grouped disagreement between two lockfiles of one project.
type Drift struct {
	Dir          string
	Ecosystem    string
	FileA, FileB string
	Items        []DriftItem
	// PlatformOnly counts differing os/cpu specific packages that were left out of Items.
	PlatformOnly int
}

// DriftItem is one package whose resolved version sets differ.
type DriftItem struct {
	Name             string
	VersionsA        []string
	VersionsB        []string
	Direct, Optional bool
	Dev              bool
}

// ResolvePackages prefers lockfiles and records grouped drift between lockfiles.
func ResolvePackages(files []Manifest) ([]Package, []Drift) {
	inv := ResolveInventory(files)
	return inv.Packages, inv.Drifts
}

var lockKinds = map[string]struct {
	eco  string
	rank int
}{
	"npm-shrinkwrap.json": {"npm", 0},
	"package-lock.json":   {"npm", 1},
	"pnpm-lock.yaml":      {"npm", 2},
	"yarn.lock":           {"npm", 3},
	"bun.lock":            {"npm", 4},
	"uv.lock":             {"PyPI", 0},
	"poetry.lock":         {"PyPI", 1},
	"Pipfile.lock":        {"PyPI", 2},
	"Cargo.lock":          {"crates.io", 0},
	"Gemfile.lock":        {"RubyGems", 0},
	"go.mod":              {"Go", 0},
	"go.sum":              {"Go", 1},
}

type project map[string]Manifest // rel path -> file

func dirOf(rel string) string { return path.Dir(filepath.ToSlash(rel)) }

func (p project) get(dir, name string) (Manifest, bool) {
	m, ok := p[path.Join(dir, name)]
	return m, ok
}

// ResolveInventory parses every supported lockfile and manifest. Output order is deterministic.
func ResolveInventory(files []Manifest) Inventory {
	proj := project{}
	var rels []string
	for _, f := range files {
		rel := filepath.ToSlash(f.Rel)
		if _, ok := proj[rel]; !ok {
			rels = append(rels, rel)
		}
		if f.Lines == nil {
			f.Lines = strings.Split(strings.ReplaceAll(string(f.Content), "\r\n", "\n"), "\n")
		}
		proj[rel] = f
	}
	sort.Strings(rels)

	type group struct{ dir, eco string }
	locks := map[group][]string{}
	var groups []group
	for _, rel := range rels {
		k, ok := lockKinds[path.Base(rel)]
		if !ok {
			continue
		}
		g := group{dirOf(rel), k.eco}
		if _, seen := locks[g]; !seen {
			groups = append(groups, g)
		}
		locks[g] = append(locks[g], rel)
	}

	var inv Inventory
	covered := map[group]bool{}
	for _, g := range groups {
		rs := locks[g]
		sort.SliceStable(rs, func(i, j int) bool {
			return lockKinds[path.Base(rs[i])].rank < lockKinds[path.Base(rs[j])].rank
		})
		if pm := packageManager(proj, g.dir); g.eco == "npm" && pm != "" {
			sort.SliceStable(rs, func(i, j int) bool {
				return strings.HasPrefix(path.Base(rs[i]), pm) && !strings.HasPrefix(path.Base(rs[j]), pm)
			})
		}
		parsed := map[string][]Package{}
		var used []string
		for _, rel := range rs {
			if err := lockfileParseError(proj[rel]); err != "" {
				inv.ParseErrors = append(inv.ParseErrors, err)
			}
			pkgs := parseLock(proj, rel)
			for i := range pkgs {
				pkgs[i].Lockfile = path.Base(rel)
				pkgs[i].LockDir = g.dir
				pkgs[i].File = proj[rel].Rel
				pkgs[i].Resolved = true
				pkgs[i].Ecosystem = g.eco
			}
			if len(pkgs) > 0 {
				parsed[rel] = pkgs
				used = append(used, rel)
			}
		}
		if len(used) == 0 {
			continue
		}
		covered[g] = true
		// go.sum lists more than the build list: it only stands in when go.mod yields nothing.
		if g.eco == "Go" {
			primary := parsed[used[0]]
			if len(used) > 1 {
				sums := map[string]string{}
				for _, p := range parsed[used[1]] {
					sums[p.Name+"@"+p.Version] = p.Integrity
				}
				for i := range primary {
					primary[i].Integrity = sums[primary[i].Key()]
				}
			}
			inv.Packages = append(inv.Packages, primary...)
			inv.Locked = append(inv.Locked, primary...)
			continue
		}
		inv.Packages = append(inv.Packages, parsed[used[0]]...)
		for _, rel := range used {
			inv.Locked = append(inv.Locked, parsed[rel]...)
		}
		for i := 1; i < len(used); i++ {
			if d, ok := compareLocks(parsed[used[0]], parsed[used[i]]); ok {
				d.Dir, d.Ecosystem = g.dir, g.eco
				d.FileA, d.FileB = proj[used[0]].Rel, proj[used[i]].Rel
				inv.Drifts = append(inv.Drifts, d)
			}
		}
	}

	// Manifest fallback only for projects without a lockfile.
	isCovered := func(dir, eco string) bool {
		if covered[group{dir, eco}] {
			return true
		}
		for d := dir; d != "." && d != "/"; {
			d = path.Dir(d)
			if !covered[group{d, eco}] {
				continue
			}
			if eco == "npm" && isNPMWorkspaceRoot(proj, d) {
				return true
			}
			if eco == "PyPI" {
				slash := "/" + dir + "/"
				if strings.Contains(slash, "/examples/") || strings.Contains(slash, "/docs/") {
					return true
				}
				if m, ok := proj.get(d, "pyproject.toml"); ok && strings.Contains(string(m.Content), "[tool.uv.workspace]") {
					return true
				}
			}
		}
		return false
	}
	for _, rel := range rels {
		f := proj[rel]
		dir := dirOf(rel)
		var pkgs []Package
		switch path.Base(rel) {
		case "package.json":
			if isCovered(dir, "npm") {
				continue
			}
			pkgs = parsePackageJSON(f)
			for i := range pkgs {
				pkgs[i].Unresolved = true
			}
		case "requirements.txt":
			if isCovered(dir, "PyPI") {
				continue
			}
			pkgs = parseRequirementsTree(proj, rel, map[string]bool{})
		default:
			continue
		}
		for i := range pkgs {
			pkgs[i].LockDir = dir
			pkgs[i].Direct = true
		}
		inv.Packages = append(inv.Packages, pkgs...)
	}
	SortPackages(inv.Packages)
	SortPackages(inv.Locked)
	return inv
}

// SortPackages orders packages deterministically.
func SortPackages(p []Package) {
	sort.SliceStable(p, func(i, j int) bool {
		a, b := p[i], p[j]
		if a.LockDir != b.LockDir {
			return a.LockDir < b.LockDir
		}
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.Lockfile != b.Lockfile {
			return a.Lockfile < b.Lockfile
		}
		return a.InstallName < b.InstallName
	})
}

var platformPrefixes = []string{"@rolldown/binding-", "@esbuild/", "@rollup/rollup-", "@img/sharp-", "@next/swc-", "@swc/core-", "lightningcss-", "@tailwindcss/oxide-", "@parcel/watcher-", "@oxc-", "@unrs/resolver-binding-", "@napi-rs/"}

func isPlatformName(name string) bool {
	for _, p := range platformPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func compareLocks(a, b []Package) (Drift, bool) {
	type info struct {
		versions               map[string]bool
		direct, optional, plat bool
		dev                    bool
	}
	index := func(ps []Package) map[string]*info {
		m := map[string]*info{}
		for _, p := range ps {
			in := m[p.Name]
			if in == nil {
				in = &info{versions: map[string]bool{}, dev: true}
				m[p.Name] = in
			}
			in.versions[p.Version] = true
			in.direct = in.direct || p.Direct
			in.optional = in.optional || p.Optional
			in.plat = in.plat || p.Platform || isPlatformName(p.Name)
			in.dev = in.dev && p.Dev
		}
		return m
	}
	ia, ib := index(a), index(b)
	var names []string
	for n := range ia {
		if ib[n] != nil {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var d Drift
	for _, n := range names {
		va, vb := sortedKeys(ia[n].versions), sortedKeys(ib[n].versions)
		if strings.Join(va, ",") == strings.Join(vb, ",") {
			continue
		}
		if ia[n].plat || ib[n].plat {
			d.PlatformOnly++
			continue
		}
		d.Items = append(d.Items, DriftItem{Name: n, VersionsA: va, VersionsB: vb,
			Direct: ia[n].direct || ib[n].direct, Optional: ia[n].optional || ib[n].optional, Dev: ia[n].dev && ib[n].dev})
	}
	return d, len(d.Items) > 0
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type packageJSON struct {
	PackageManager       string            `json:"packageManager"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Workspaces           json.RawMessage   `json:"workspaces"`
}

func readPackageJSON(proj project, dir string) (packageJSON, bool) {
	var raw packageJSON
	m, ok := proj.get(dir, "package.json")
	if !ok || json.Unmarshal(m.Content, &raw) != nil {
		return raw, false
	}
	return raw, true
}

func packageManager(proj project, dir string) string {
	raw, _ := readPackageJSON(proj, dir)
	name, _, _ := strings.Cut(raw.PackageManager, "@")
	switch name {
	case "npm":
		return "package-lock"
	case "pnpm", "yarn", "bun":
		return name
	}
	return ""
}

func isNPMWorkspaceRoot(proj project, dir string) bool {
	if _, ok := proj.get(dir, "pnpm-workspace.yaml"); ok {
		return true
	}
	raw, ok := readPackageJSON(proj, dir)
	return ok && len(raw.Workspaces) > 0
}

// manifestRoots returns the declared prod and dev dependency specs (name to range)
// of a project directory and its workspace members.
func manifestRoots(proj project, dir string) (prod, dev [][2]string) {
	dirs := []string{dir}
	if isNPMWorkspaceRoot(proj, dir) {
		for _, rel := range sortedKeys(proj) {
			d := dirOf(rel)
			if path.Base(rel) == "package.json" && d != dir && (dir == "." || strings.HasPrefix(d, dir+"/")) {
				dirs = append(dirs, d)
			}
		}
	}
	for _, d := range dirs {
		raw, ok := readPackageJSON(proj, d)
		if !ok {
			continue
		}
		for _, m := range []map[string]string{raw.Dependencies, raw.OptionalDependencies, raw.PeerDependencies} {
			for _, n := range sortedKeys(m) {
				prod = append(prod, [2]string{n, m[n]})
			}
		}
		for _, n := range sortedKeys(raw.DevDependencies) {
			dev = append(dev, [2]string{n, raw.DevDependencies[n]})
		}
	}
	return prod, dev
}

func parseLock(proj project, rel string) []Package {
	f := proj[rel]
	dir := dirOf(rel)
	switch path.Base(rel) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return parsePackageLock(f)
	case "bun.lock":
		return parseBunLock(f)
	case "pnpm-lock.yaml":
		return parsePNPM(f)
	case "yarn.lock":
		prod, dev := manifestRoots(proj, dir)
		return parseYarn(f, prod, dev)
	case "uv.lock":
		return parseUVLock(f)
	case "poetry.lock":
		m, _ := proj.get(dir, "pyproject.toml")
		return parsePoetry(f, m)
	case "Pipfile.lock":
		return parsePipfileLock(f)
	case "Cargo.lock":
		m, _ := proj.get(dir, "Cargo.toml")
		return parseCargoLock(f, m)
	case "Gemfile.lock":
		m, _ := proj.get(dir, "Gemfile")
		return parseGemfileLock(f, m)
	case "go.mod":
		return parseGoMod(f)
	case "go.sum":
		return parseGoSum(f)
	}
	return nil
}

func lockfileParseError(f Manifest) string {
	if len(bytesTrim(f.Content)) == 0 {
		return ""
	}
	base := path.Base(f.Rel)
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json", "Pipfile.lock":
		var v any
		if err := json.Unmarshal(f.Content, &v); err != nil {
			return f.Rel + ": " + err.Error()
		}
	case "pnpm-lock.yaml":
		var v any
		if err := yaml.Unmarshal(f.Content, &v); err != nil {
			return f.Rel + ": " + err.Error()
		}
	}
	return ""
}

func bytesTrim(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}
