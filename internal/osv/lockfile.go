package osv

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ResolvePackages prefers lockfiles and records drift between lockfiles.
func ResolvePackages(files []Manifest) (pkgs []Package, drift []Drift) {
	type hit struct {
		pkg  Package
		lock string
	}
	byEco := map[string][]hit{}
	hasLock := map[string]bool{}
	var manifests []Manifest

	for _, f := range files {
		base := filepath.Base(f.Path)
		switch base {
		case "package-lock.json":
			hasLock["npm"] = true
			for _, p := range parsePackageLock(f) {
				byEco["npm"] = append(byEco["npm"], hit{p, "package-lock.json"})
			}
		case "npm-shrinkwrap.json":
			hasLock["npm"] = true
			for _, p := range parsePackageLock(f) {
				p.File = f.Rel
				byEco["npm"] = append(byEco["npm"], hit{p, "npm-shrinkwrap.json"})
			}
		case "bun.lock":
			hasLock["npm"] = true
			for _, p := range parseBunLock(f) {
				byEco["npm"] = append(byEco["npm"], hit{p, "bun.lock"})
			}
		case "pnpm-lock.yaml":
			hasLock["npm"] = true
			for _, p := range parsePNPM(f) {
				byEco["npm"] = append(byEco["npm"], hit{p, "pnpm-lock.yaml"})
			}
		case "yarn.lock":
			hasLock["npm"] = true
			for _, p := range parseYarn(f) {
				byEco["npm"] = append(byEco["npm"], hit{p, "yarn.lock"})
			}
		case "poetry.lock":
			hasLock["pypi"] = true
			for _, p := range parsePoetry(f) {
				byEco["pypi"] = append(byEco["pypi"], hit{p, "poetry.lock"})
			}
		case "go.mod":
			for _, p := range parseGoMod(f) {
				p.Resolved = true
				pkgs = append(pkgs, p)
			}
		case "package.json", "requirements.txt":
			manifests = append(manifests, f)
		}
	}

	// Drift: same package, different resolved versions across lockfiles.
	type verSrc struct{ version, lock, file string }
	seen := map[string][]verSrc{}
	for _, eco := range []string{"npm", "pypi"} {
		for _, h := range byEco[eco] {
			key := eco + "|" + h.pkg.Name
			seen[key] = append(seen[key], verSrc{h.pkg.Version, h.lock, h.pkg.File})
		}
	}
	for key, vers := range seen {
		uniq := map[string]verSrc{}
		for _, v := range vers {
			uniq[v.lock] = v
		}
		if len(uniq) < 2 {
			continue
		}
		versions := map[string]bool{}
		var parts []string
		for _, v := range uniq {
			versions[v.version] = true
			parts = append(parts, v.lock+"="+v.version)
		}
		if len(versions) > 1 {
			name := key[strings.Index(key, "|")+1:]
			drift = append(drift, Drift{Name: name, Detail: strings.Join(parts, ", ")})
		}
	}

	emitted := map[string]bool{}
	for _, eco := range []string{"npm", "pypi"} {
		for _, h := range byEco[eco] {
			id := h.pkg.Ecosystem + "|" + h.pkg.Name + "|" + h.pkg.Version + "|" + h.lock
			if emitted[id] {
				continue
			}
			emitted[id] = true
			h.pkg.Resolved = true
			h.pkg.Lockfile = h.lock
			pkgs = append(pkgs, h.pkg)
		}
	}

	for _, f := range manifests {
		base := filepath.Base(f.Path)
		if base == "package.json" && !hasLock["npm"] {
			for _, p := range parsePackageJSON(f) {
				p.Unresolved = true
				pkgs = append(pkgs, p)
			}
		}
		if base == "requirements.txt" && !hasLock["pypi"] {
			for _, p := range parseRequirements(f) {
				p.Unresolved = p.Version == "" || strings.ContainsAny(p.Version, "<>~")
				pkgs = append(pkgs, p)
			}
		}
	}
	return pkgs, drift
}

// Drift is a lockfile disagreement.
type Drift struct {
	Name   string
	Detail string
}

func parsePackageLock(f Manifest) []Package {
	var raw struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version      string                     `json:"version"`
			Dev          bool                       `json:"dev"`
			Dependencies map[string]json.RawMessage `json:"dependencies"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	var out []Package
	if len(raw.Packages) > 0 {
		for path, meta := range raw.Packages {
			if path == "" || meta.Version == "" {
				continue
			}
			name := path
			if i := strings.LastIndex(path, "node_modules/"); i >= 0 {
				name = path[i+len("node_modules/"):]
			}
			out = append(out, Package{Name: name, Version: meta.Version, Ecosystem: "npm", File: f.Rel, Dev: meta.Dev})
		}
		return out
	}
	var walk func(map[string]struct {
		Version      string                     `json:"version"`
		Dev          bool                       `json:"dev"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	})
	// v1 fallback
	for name, meta := range raw.Dependencies {
		if meta.Version == "" {
			continue
		}
		out = append(out, Package{Name: name, Version: meta.Version, Ecosystem: "npm", File: f.Rel, Dev: meta.Dev})
	}
	_ = walk
	return out
}

func parseBunLock(f Manifest) []Package {
	text := stripJSONC(string(f.Content))
	var raw struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return parseBunLockLines(f)
	}
	var out []Package
	for name, rawPkg := range raw.Packages {
		var arr []any
		version := ""
		if err := json.Unmarshal(rawPkg, &arr); err == nil && len(arr) > 0 {
			if s, ok := arr[0].(string); ok {
				version = versionFromSpec(s)
			}
		} else {
			var obj struct {
				Version string `json:"version"`
			}
			if json.Unmarshal(rawPkg, &obj) == nil {
				version = obj.Version
			}
		}
		if version == "" {
			continue
		}
		pkgName := name
		if i := strings.LastIndex(name, "node_modules/"); i >= 0 {
			pkgName = name[i+len("node_modules/"):]
		}
		out = append(out, Package{Name: pkgName, Version: version, Ecosystem: "npm", File: f.Rel})
	}
	return out
}

func parseBunLockLines(f Manifest) []Package {
	var out []Package
	re := regexp.MustCompile(`"([^"]+)":\s*\["([^"]+)"`)
	for _, m := range re.FindAllStringSubmatch(string(f.Content), -1) {
		out = append(out, Package{Name: m[1], Version: versionFromSpec(m[2]), Ecosystem: "npm", File: f.Rel})
	}
	return out
}

func versionFromSpec(spec string) string {
	// lodash@4.17.21 or @scope/pkg@1.2.3
	if strings.HasPrefix(spec, "@") {
		if i := strings.LastIndex(spec, "@"); i > 0 {
			return spec[i+1:]
		}
	}
	if i := strings.LastIndex(spec, "@"); i >= 0 {
		return spec[i+1:]
	}
	return spec
}

func parsePNPM(f Manifest) []Package {
	var raw struct {
		Packages map[string]struct {
			Dev bool `json:"dev"`
		} `json:"packages"`
	}
	if err := yaml.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	var out []Package
	for key, meta := range raw.Packages {
		name, ver := splitPNPMKey(key)
		if name == "" || ver == "" {
			continue
		}
		out = append(out, Package{Name: name, Version: ver, Ecosystem: "npm", File: f.Rel, Dev: meta.Dev})
	}
	return out
}

func splitPNPMKey(key string) (string, string) {
	key = strings.TrimPrefix(key, "/")
	// /lodash/4.17.21 or /@scope/name/1.0.0 or lodash@4.17.21
	if strings.Contains(key, "@") && !strings.HasPrefix(key, "@") {
		name, ver, ok := strings.Cut(key, "@")
		if ok {
			return name, ver
		}
	}
	if strings.HasPrefix(key, "@") {
		// @scope/name/1.2.3 or @scope/name@1.2.3
		if i := strings.LastIndex(key, "@"); i > 0 {
			return key[:i], key[i+1:]
		}
		parts := strings.Split(key, "/")
		if len(parts) >= 3 {
			return parts[0] + "/" + parts[1], parts[2]
		}
	}
	parts := strings.Split(key, "/")
	if len(parts) >= 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

func parseYarn(f Manifest) []Package {
	var out []Package
	var names []string
	for _, line := range f.Lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			header := strings.TrimSuffix(strings.TrimSpace(line), ":")
			header = strings.Trim(header, `"`)
			names = names[:0]
			for _, part := range strings.Split(header, ",") {
				part = strings.TrimSpace(strings.Trim(part, `"`))
				names = append(names, yarnName(part))
			}
			continue
		}
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "version ") && len(names) > 0 {
			ver := strings.Trim(strings.TrimPrefix(trim, "version "), `"`)
			for _, name := range names {
				if name == "" {
					continue
				}
				out = append(out, Package{Name: name, Version: ver, Ecosystem: "npm", File: f.Rel})
			}
		}
	}
	return out
}

func yarnName(spec string) string {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "@") {
		if i := strings.Index(spec[1:], "@"); i >= 0 {
			return spec[:i+1]
		}
		return spec
	}
	if i := strings.Index(spec, "@"); i >= 0 {
		return spec[:i]
	}
	return spec
}

func parsePoetry(f Manifest) []Package {
	var raw struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
		} `toml:"package"`
	}
	// poetry.lock is TOML; parse the simple repeated tables without a TOML dependency.
	_ = raw
	var out []Package
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			out = append(out, Package{Name: name, Version: ver, Ecosystem: "PyPI", File: f.Rel})
		}
		name, ver = "", ""
	}
	for _, line := range f.Lines {
		trim := strings.TrimSpace(line)
		if trim == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(trim, "name = ") {
			name = strings.Trim(strings.TrimPrefix(trim, "name = "), `"`)
		}
		if strings.HasPrefix(trim, "version = ") {
			ver = strings.Trim(strings.TrimPrefix(trim, "version = "), `"`)
		}
	}
	flush()
	return out
}

func stripJSONC(s string) string {
	var b strings.Builder
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}
	// trailing commas
	out := b.String()
	out = regexp.MustCompile(`,(\s*[}\]])`).ReplaceAllString(out, "$1")
	return out
}
