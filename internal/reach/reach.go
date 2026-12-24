// Package reach decides whether vulnerable dependencies are used: it reads
// imports outside comments and strings, classifies the importing file and
// follows lockfile dependency edges.
package reach

import (
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/lex"
	"github.com/aditya-c7/scanbase/internal/osv"
)

// File is a first-party source file.
type File struct {
	Rel   string
	Lines []string
}

// Role is how an importing file takes part in the product.
type Role int

// File roles, from most to least exposed.
const (
	RoleProd Role = iota
	RoleBuild
	RoleTest
	roleCount
)

func (r Role) String() string {
	switch r {
	case RoleBuild:
		return "build"
	case RoleTest:
		return "test"
	}
	return "prod"
}

var reBuildConfig = regexp.MustCompile(`^(vite|vitest|webpack|rollup|esbuild|jest|babel|eslint|postcss|tailwind|playwright|cypress|tsup|drizzle|prettier|stylelint|commitlint|svelte|astro|next|nuxt)\b.*\.config(\.[\w-]+)?\.(js|ts|mjs|cjs|cts|mts)$|^\.(eslintrc|babelrc)\.(js|cjs)$|^(gulpfile|gruntfile)\.[cm]?[jt]s$|^setup\.py$`)

// ClassifyFile returns the role of a first-party file.
func ClassifyFile(rel string) Role {
	p := strings.ToLower(filepath.ToSlash(rel))
	base := path.Base(p)
	if finding.TestPath(p) || strings.HasPrefix(p, "__tests__/") || strings.Contains(p, "/__mocks__/") ||
		base == "conftest.py" || (strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py")) {
		return RoleTest
	}
	slash := "/" + p
	if strings.Contains(slash, "/scripts/") || strings.Contains(slash, "/.storybook/") || strings.Contains(slash, "/dev/") || strings.Contains(slash, "/docs/") ||
		(strings.HasSuffix(p, ".go") && strings.Contains(slash, "/tools/")) || reBuildConfig.MatchString(base) {
		return RoleBuild
	}
	return RoleProd
}

type ref struct {
	file string
	line int
}

// Graph maps import names to the files that import them, per ecosystem and role.
type Graph struct {
	// Prod and Dev keep the direct importers by import name.
	Prod map[string][]string
	Dev  map[string][]string

	imports [roleCount]map[string]map[string]ref // role, ecosystem, name
	goPaths map[string]bool
	seen    map[string]bool // ecosystems with source files
	// config holds string literals of build config files (plugin names).
	config map[string]ref
}

var (
	reJSImport = regexp.MustCompile(`(?:\brequire(?:\.resolve)?\s*\(\s*|\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)(?:'([^'\n]+)'|"([^"\n]+)"|\x60([^\x60$\n]+)\x60)`)
	rePyImport = regexp.MustCompile(`(?m)^[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b|import[ \t]+([A-Za-z_][\w.]*(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*(?:[ \t]+as[ \t]+\w+)?)*))`)
	reRsUse    = regexp.MustCompile(`(?m)\b(?:use|extern[ \t]+crate)[ \t]+(?:::)?([a-z_][a-z0-9_]*)|\b([a-z_][a-z0-9_]*)::`)
	reRbReq    = regexp.MustCompile(`(?m)\brequire[ \t(]+['"]([^'".][^'"]*)['"]`)
	reLiteral  = regexp.MustCompile(`['"]((?:@[\w.-]+/)?[\w.-]+)['"]`)
)

// pyImportNames lists distributions whose import name differs from the package name.
var pyImportNames = map[string][]string{
	"pyyaml": {"yaml"}, "opencv-python": {"cv2"}, "opencv-python-headless": {"cv2"}, "pillow": {"PIL"},
	"beautifulsoup4": {"bs4"}, "scikit-learn": {"sklearn"}, "scikit-image": {"skimage"}, "python-dotenv": {"dotenv"},
	"pyjwt": {"jwt"}, "python-jose": {"jose"}, "python-dateutil": {"dateutil"}, "pycryptodome": {"Crypto"},
	"pycryptodomex": {"Cryptodome"}, "djangorestframework": {"rest_framework"}, "psycopg2-binary": {"psycopg2"},
	"mysqlclient": {"MySQLdb"}, "pymysql": {"pymysql"}, "google-cloud-storage": {"google"}, "protobuf": {"google"},
	"pyzmq": {"zmq"}, "msgpack-python": {"msgpack"}, "attrs": {"attr", "attrs"}, "setuptools": {"setuptools", "pkg_resources"},
	"gitpython": {"git"}, "pyopenssl": {"OpenSSL"}, "python-multipart": {"multipart", "python_multipart"},
	"discord-py": {"discord"}, "websocket-client": {"websocket"}, "dnspython": {"dns"}, "pyserial": {"serial"},
	"grpcio": {"grpc"}, "django-cors-headers": {"corsheaders"}, "ruamel-yaml": {"ruamel"}, "markupsafe": {"markupsafe"},
}

// ImportNames returns the names under which a package can be imported.
func ImportNames(p osv.Package) []string {
	switch p.Ecosystem {
	case "PyPI":
		n := osv.NormalizePyPI(p.Name)
		if m, ok := pyImportNames[n]; ok {
			return m
		}
		return []string{strings.ReplaceAll(n, "-", "_")}
	case "crates.io":
		return []string{strings.ReplaceAll(p.Name, "-", "_")}
	case "RubyGems":
		return []string{p.Name, strings.ReplaceAll(p.Name, "-", "/")}
	}
	if p.InstallName != "" {
		return []string{p.InstallName}
	}
	return []string{p.Name}
}

func ecosystemOf(ext string) (string, lex.Lang) {
	switch ext {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro":
		return "npm", lex.LangJS
	case ".py":
		return "PyPI", lex.LangPython
	case ".go":
		return "Go", lex.LangGo
	case ".rs":
		return "crates.io", lex.LangGo // Go comment and string syntax is close enough
	case ".rb":
		return "RubyGems", ""
	}
	return "", ""
}

// codeMatches runs re over src and keeps matches that start in code, not in a
// comment or string.
func codeMatches(re *regexp.Regexp, src string, mask []byte) [][]int {
	var out [][]int
	for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
		i := m[0]
		for i < m[1] && (src[i] == ' ' || src[i] == '\t') {
			i++
		}
		if mask == nil || (i < len(mask) && mask[i] == src[i]) {
			out = append(out, m)
		}
	}
	return out
}

// Build indexes first-party imports.
func Build(files []File) Graph {
	g := Graph{Prod: map[string][]string{}, Dev: map[string][]string{}, goPaths: map[string]bool{}, seen: map[string]bool{}, config: map[string]ref{}}
	for i := range g.imports {
		g.imports[i] = map[string]map[string]ref{}
	}
	sorted := append([]File(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Rel < sorted[j].Rel })
	for _, f := range sorted {
		ext := strings.ToLower(filepath.Ext(f.Rel))
		eco, lang := ecosystemOf(ext)
		if eco == "" {
			continue
		}
		g.seen[eco] = true
		role := ClassifyFile(f.Rel)
		src := strings.Join(f.Lines, "\n")
		var mask []byte
		switch {
		case ext == ".vue" || ext == ".svelte" || ext == ".astro":
		case lang != "":
			mask = lex.CodeMask(lang, []byte(src))
		}
		add := func(name string, off int) {
			if name == "" {
				return
			}
			line := 1 + strings.Count(src[:off], "\n")
			useRole := role
			if useRole == RoleProd && DevOnlyLine(f.Rel, f.Lines, line) {
				useRole = RoleBuild
			}
			m := g.imports[useRole][eco]
			if m == nil {
				m = map[string]ref{}
				g.imports[useRole][eco] = m
			}
			if _, ok := m[name]; ok {
				return
			}
			m[name] = ref{f.Rel, line}
			if useRole == RoleProd {
				g.Prod[name] = append(g.Prod[name], f.Rel)
			} else {
				g.Dev[name] = append(g.Dev[name], f.Rel)
			}
		}
		switch eco {
		case "npm":
			for _, m := range codeMatches(reJSImport, src, mask) {
				// "import type" and "export type ... from" vanish at build time.
				lineStart := strings.LastIndexByte(src[:m[0]], '\n') + 1
				head := strings.TrimSpace(src[lineStart:m[0]])
				if strings.HasPrefix(head, "import type ") || strings.HasPrefix(head, "export type ") {
					continue
				}
				for k := 2; k+1 < len(m); k += 2 {
					if m[k] >= 0 {
						add(jsPackageName(src[m[k]:m[k+1]]), m[0])
					}
				}
			}
			if role == RoleBuild && reBuildConfig.MatchString(strings.ToLower(path.Base(filepath.ToSlash(f.Rel)))) {
				for _, m := range reLiteral.FindAllStringSubmatch(src, -1) {
					if _, ok := g.config[m[1]]; !ok {
						g.config[m[1]] = ref{f.Rel, 1}
					}
				}
			}
		case "PyPI":
			for _, m := range codeMatches(rePyImport, src, mask) {
				if m[2] >= 0 {
					if !strings.HasPrefix(src[m[2]:m[3]], ".") {
						add(strings.Split(src[m[2]:m[3]], ".")[0], m[0])
					}
					continue
				}
				for _, part := range strings.Split(src[m[4]:m[5]], ",") {
					if fl := strings.Fields(part); len(fl) > 0 {
						add(strings.Split(fl[0], ".")[0], m[0])
					}
				}
			}
		case "Go":
			fset := token.NewFileSet()
			af, _ := parser.ParseFile(fset, f.Rel, src, parser.ImportsOnly)
			if af == nil {
				continue
			}
			for _, im := range af.Imports {
				p, err := strconv.Unquote(im.Path.Value)
				if err != nil {
					continue
				}
				if role == RoleProd {
					g.goPaths[p] = true
				}
				add(p, fset.Position(im.Pos()).Offset)
			}
		case "crates.io":
			for _, m := range codeMatches(reRsUse, src, mask) {
				for k := 2; k+1 < len(m); k += 2 {
					if m[k] >= 0 {
						add(src[m[k]:m[k+1]], m[0])
					}
				}
			}
		case "RubyGems":
			for _, line := range strings.Split(src, "\n") {
				if t := strings.TrimSpace(line); !strings.HasPrefix(t, "#") {
					if m := reRbReq.FindStringSubmatch(t); m != nil {
						add(m[1], strings.Index(src, line))
					}
				}
			}
		}
	}
	return g
}

func jsPackageName(spec string) string {
	if spec == "" || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.Contains(spec, ":") && !strings.HasPrefix(spec, "node:") {
		return ""
	}
	spec = strings.TrimPrefix(spec, "node:")
	parts := strings.Split(spec, "/")
	if strings.HasPrefix(spec, "@") {
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return ""
	}
	return parts[0]
}

// Use is the verdict for one package.
type Use struct {
	Reach finding.Reachability
	Scope string
	Path  []string // dependency path from the imported package
	Note  string
}

type inventory struct {
	nodes []osv.Package
	index map[string]int
	paths [roleCount]map[int][]string
	// declared holds packages reachable from a declared production dependency.
	declared map[int]string
}

func (g Graph) importRef(role Role, p osv.Package) (ref, bool) {
	m := g.imports[role][p.Ecosystem]
	if p.Ecosystem == "Go" {
		var keys []string
		for k := range m {
			if k == p.Name || strings.HasPrefix(k, p.Name+"/") {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			return ref{}, false
		}
		sort.Strings(keys)
		return m[keys[0]], true
	}
	for _, n := range ImportNames(p) {
		if r, ok := m[n]; ok {
			return r, true
		}
	}
	if role == RoleBuild && p.Ecosystem == "npm" {
		if r, ok := g.config[p.InstallName]; ok && p.InstallName != "" {
			return r, true
		}
	}
	return ref{}, false
}

// bfs records the shortest dependency path from each seed.
func (in *inventory) bfs(seeds []int) map[int][]string {
	paths := map[int][]string{}
	queue := []int{}
	for _, s := range seeds {
		paths[s] = []string{in.nodes[s].Key()}
		queue = append(queue, s)
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, d := range in.nodes[n].Deps {
			i, ok := in.index[d]
			if !ok {
				continue
			}
			if _, done := paths[i]; done {
				continue
			}
			paths[i] = append(append([]string(nil), paths[n]...), in.nodes[i].Key())
			queue = append(queue, i)
		}
	}
	return paths
}

func (g Graph) analyze(pkgs []osv.Package) *inventory {
	in := &inventory{index: map[string]int{}, nodes: pkgs, declared: map[int]string{}}
	for i, p := range pkgs {
		in.index[p.Key()] = i
	}
	for role := RoleProd; role < roleCount; role++ {
		var seeds []int
		for i, p := range pkgs {
			if _, ok := g.importRef(role, p); ok {
				seeds = append(seeds, i)
			}
		}
		in.paths[role] = in.bfs(seeds)
	}
	var direct []int
	for i, p := range pkgs {
		if p.Direct && !p.Dev {
			direct = append(direct, i)
		}
	}
	for i, pth := range in.bfs(direct) {
		in.declared[i] = pth[0]
	}
	return in
}

func (g Graph) verdict(in *inventory, i int) Use {
	p := in.nodes[i]
	if pth, ok := in.paths[RoleProd][i]; ok {
		if len(pth) == 1 {
			r, _ := g.importRef(RoleProd, p)
			u := Use{Reach: finding.ReachReachable, Scope: "production", Note: "imported by prod code: " + r.file + ":" + strconv.Itoa(r.line)}
			if p.Dev {
				u.Note += " (declared as a dev dependency)"
			}
			return u
		}
		root := in.nodes[in.index[pth[0]]]
		r, _ := g.importRef(RoleProd, root)
		return Use{Reach: finding.ReachPotentially, Scope: "production", Path: pth,
			Note: "transitive dependency of " + root.Name + " (imported by " + r.file + ":" + strconv.Itoa(r.line) + "): " + strings.Join(pth, " -> ")}
	}
	for _, role := range []Role{RoleBuild, RoleTest} {
		pth, ok := in.paths[role][i]
		if !ok {
			continue
		}
		// A declared production dependency stays production even if scripts also use it.
		if root, decl := in.declared[i]; decl && !p.Dev && role == RoleBuild {
			return Use{Reach: finding.ReachPotentially, Scope: "production", Note: "declared production dependency (via " + root + "), also used by build tooling"}
		}
		start := in.nodes[in.index[pth[0]]]
		r, _ := g.importRef(role, start)
		u := Use{Reach: finding.ReachDevOnly, Scope: "build", Path: pth, Note: "build tooling only: " + r.file + ":" + strconv.Itoa(r.line)}
		if role == RoleTest {
			u.Reach, u.Scope, u.Note = finding.ReachTestOnly, "test", "imported only by tests: "+r.file+":"+strconv.Itoa(r.line)
		}
		if len(pth) > 1 {
			u.Note += " via " + strings.Join(pth, " -> ")
		}
		return u
	}
	switch {
	case p.Dev:
		return Use{Reach: finding.ReachDevOnly, Scope: "development", Note: "dev dependency, not imported by runtime code"}
	case !g.seen[p.Ecosystem]:
		return Use{Reach: finding.ReachPotentially, Scope: "production", Note: "no " + p.Ecosystem + " source files to check imports against"}
	case p.Ecosystem == "RubyGems" || p.Ecosystem == "crates.io":
		return Use{Reach: finding.ReachPotentially, Scope: "production", Note: "no import found; " + p.Ecosystem + " can load code without a visible import"}
	case p.Direct:
		return Use{Reach: finding.ReachPotentially, Scope: "production", Note: "declared production dependency, no import found"}
	}
	if root, ok := in.declared[i]; ok {
		return Use{Reach: finding.ReachPotentially, Scope: "production", Note: "transitive dependency of declared production dependency " + root}
	}
	if p.Ecosystem == "Go" || p.Lockfile == "" || p.Lockfile == "Pipfile.lock" {
		return Use{Reach: finding.ReachPotentially, Scope: "production", Note: "no import found and the lockfile records no dependency edges"}
	}
	return Use{Reach: finding.ReachUnreachable, Scope: "production", Note: "no import chain from first-party source or declared production dependencies"}
}

// Tag sets reachability on dependency findings from direct imports only.
func Tag(fs []finding.Finding, g Graph) { TagWithInventory(fs, g, nil) }

// TagWithInventory sets reachability on dependency findings, following
// lockfile dependency edges to cover transitive packages.
func TagWithInventory(fs []finding.Finding, g Graph, pkgs []osv.Package) {
	groups := map[string][]osv.Package{}
	for _, p := range pkgs {
		k := p.File + "|" + p.Ecosystem
		groups[k] = append(groups[k], p)
	}
	cache := map[string]*inventory{}
	for i := range fs {
		f := &fs[i]
		if !strings.HasPrefix(f.RuleID, "osv.") {
			continue
		}
		fl := strings.Fields(f.Snippet) // "name version"
		if len(fl) == 0 {
			continue
		}
		name, version := fl[0], ""
		if len(fl) > 1 {
			version = fl[1]
		}
		var keys []string
		for k := range groups {
			if strings.HasPrefix(k, f.File+"|") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		found := false
		var use Use
		var p osv.Package
		for _, k := range keys {
			in := cache[k]
			if in == nil {
				in = g.analyze(groups[k])
				cache[k] = in
			}
			if n, ok := in.index[name+"@"+version]; ok {
				p, use, found = in.nodes[n], g.verdict(in, n), true
				break
			}
		}
		if !found {
			// No inventory: judge from the package name alone.
			p = osv.Package{Name: name, Version: version, Ecosystem: "npm", Dev: f.Dev, Direct: true}
			for _, eco := range []string{"npm", "PyPI", "Go", "crates.io", "RubyGems"} {
				q := p
				q.Ecosystem = eco
				if _, ok := g.importRef(RoleProd, q); ok {
					p = q
				} else if _, ok := g.importRef(RoleBuild, q); ok {
					p = q
				}
			}
			in := g.analyze([]osv.Package{p})
			use = g.verdict(in, 0)
		}
		if p.Ecosystem == "Go" && use.Reach == finding.ReachReachable && len(f.VulnImports) > 0 {
			hit := ""
			for _, v := range f.VulnImports {
				if g.goPaths[v] {
					hit = v
					break
				}
			}
			if hit == "" {
				use.Reach = finding.ReachPotentially
				use.Note += "; vulnerable package path not imported by first-party code"
			} else {
				use.Note += "; imports vulnerable package " + hit
			}
		}
		if f.Malicious && (use.Reach == finding.ReachUnreachable || use.Reach == finding.ReachTestOnly) {
			use.Reach = finding.ReachPotentially
			use.Note += "; malicious packages run at install time regardless of imports"
		}
		f.Reachability, f.Scope, f.DepPath = use.Reach, use.Scope, use.Path
		f.Evidence = append(f.Evidence, "reachability: "+use.Note)
		if use.Reach == finding.ReachUnreachable {
			f.Confidence = finding.ConfidenceLow
		}
	}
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
		a := by[f.Snippet]
		if a == nil {
			a = &agg{}
			by[f.Snippet] = a
		}
		a.count++
		if f.FixDiff != "" && (a.fixed == "" || osv.CompareVersions(f.FixDiff, a.fixed) > 0) {
			a.fixed = f.FixDiff
		}
	}
	for i := range fs {
		a := by[fs[i].Snippet]
		if !strings.HasPrefix(fs[i].RuleID, "osv.") || a == nil || a.count < 2 {
			continue
		}
		name, _, _ := strings.Cut(fs[i].Snippet, " ")
		note := "root cause: upgrade " + name
		if a.fixed != "" {
			note += " to " + a.fixed + "+"
		}
		note += " resolves " + strconv.Itoa(a.count) + " advisories"
		fs[i].Evidence = append(fs[i].Evidence, note)
		fs[i].Remediation = note + ". " + fs[i].Remediation
	}
}
