package osv

import (
	"encoding/json"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type npmEntry struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Resolved             string            `json:"resolved"`
	Integrity            string            `json:"integrity"`
	Dev                  bool              `json:"dev"`
	Optional             bool              `json:"optional"`
	DevOptional          bool              `json:"devOptional"`
	Peer                 bool              `json:"peer"`
	Link                 bool              `json:"link"`
	HasInstallScript     bool              `json:"hasInstallScript"`
	OS                   []string          `json:"os"`
	CPU                  []string          `json:"cpu"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type npmV1 struct {
	Version      string            `json:"version"`
	Resolved     string            `json:"resolved"`
	Integrity    string            `json:"integrity"`
	Dev          bool              `json:"dev"`
	Optional     bool              `json:"optional"`
	Requires     map[string]string `json:"requires"`
	Dependencies map[string]npmV1  `json:"dependencies"`
}

func parsePackageLock(f Manifest) []Package {
	var raw struct {
		Packages     map[string]npmEntry `json:"packages"`
		Dependencies map[string]npmV1    `json:"dependencies"`
	}
	if err := json.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	if len(raw.Packages) == 0 {
		return parsePackageLockV1(raw.Dependencies)
	}
	var g depGraph
	idx := map[string]int{}
	paths := sortedKeys(raw.Packages)
	for _, p := range paths {
		m := raw.Packages[p]
		i := strings.LastIndex(p, "node_modules/")
		if i < 0 || m.Link || m.Version == "" {
			continue
		}
		install := p[i+len("node_modules/"):]
		name := install
		if m.Name != "" {
			name = m.Name
		}
		idx[p] = g.add(Package{Name: name, InstallName: install, InstallPath: p, Version: m.Version,
			Dev: m.Dev, Optional: m.Optional || m.DevOptional, Peer: m.Peer, ResolvedURL: m.Resolved,
			Integrity: m.Integrity, HasInstallScript: m.HasInstallScript, Platform: len(m.OS)+len(m.CPU) > 0})
	}
	resolve := func(from, dep string) int {
		for {
			cand := "node_modules/" + dep
			if from != "" {
				cand = from + "/" + cand
			}
			if i, ok := idx[cand]; ok {
				return i
			}
			if from == "" {
				return -1
			}
			if j := strings.LastIndex(from, "node_modules/"); j > 0 {
				from = strings.TrimSuffix(from[:j], "/")
			} else {
				from = ""
			}
		}
	}
	var prod, dev []int
	for _, p := range paths {
		m := raw.Packages[p]
		if !strings.Contains(p, "node_modules/") { // root or workspace member
			for _, deps := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
				for _, d := range sortedKeys(deps) {
					prod = append(prod, resolve(p, d))
				}
			}
			for _, d := range sortedKeys(m.DevDependencies) {
				dev = append(dev, resolve(p, d))
			}
			continue
		}
		from, ok := idx[p]
		if !ok {
			continue
		}
		for _, deps := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
			for _, d := range sortedKeys(deps) {
				g.link(from, resolve(p, d))
			}
		}
	}
	g.markRoots(prod, dev, false)
	return g.packages()
}

func parsePackageLockV1(root map[string]npmV1) []Package {
	var g depGraph
	type scope struct {
		ids    map[string]int
		parent *scope
	}
	lookup := func(s *scope, n string) int {
		for ; s != nil; s = s.parent {
			if i, ok := s.ids[n]; ok {
				return i
			}
		}
		return -1
	}
	var walk func(map[string]npmV1, *scope, string)
	walk = func(m map[string]npmV1, parent *scope, prefix string) {
		s := &scope{ids: map[string]int{}, parent: parent}
		names := sortedKeys(m)
		for _, n := range names {
			e := m[n]
			name, ver := n, e.Version
			if strings.HasPrefix(ver, "npm:") {
				name, ver = splitSpec(strings.TrimPrefix(ver, "npm:"))
			}
			s.ids[n] = g.add(Package{Name: name, InstallName: n, InstallPath: prefix + "node_modules/" + n, Version: ver,
				Dev: e.Dev, Optional: e.Optional, ResolvedURL: e.Resolved, Integrity: e.Integrity})
		}
		for _, n := range names {
			e := m[n]
			child := s
			if len(e.Dependencies) > 0 {
				before := len(g.nodes)
				walk(e.Dependencies, s, prefix+"node_modules/"+n+"/")
				child = &scope{ids: map[string]int{}, parent: s}
				for i := before; i < len(g.nodes); i++ {
					if g.nodes[i].InstallPath == prefix+"node_modules/"+n+"/node_modules/"+g.nodes[i].InstallName {
						child.ids[g.nodes[i].InstallName] = i
					}
				}
			}
			for _, d := range sortedKeys(e.Requires) {
				g.link(s.ids[n], lookup(child, d))
			}
		}
	}
	walk(root, nil, "")
	return g.packages()
}

// splitSpec splits "name@version", keeping a leading scope "@".
func splitSpec(spec string) (string, string) {
	if len(spec) < 2 {
		return spec, ""
	}
	if i := strings.Index(spec[1:], "@"); i >= 0 {
		return spec[:i+1], spec[i+2:]
	}
	return spec, ""
}

type bunDeps struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	OS                   any               `json:"os"`
	CPU                  any               `json:"cpu"`
}

// bunSegments splits a bun package key such as "@a/b/c" into install names.
func bunSegments(key string) []string {
	parts := strings.Split(key, "/")
	var out []string
	for i := 0; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			out = append(out, parts[i]+"/"+parts[i+1])
			i++
			continue
		}
		out = append(out, parts[i])
	}
	return out
}

func parseBunLock(f Manifest) []Package {
	var raw struct {
		Workspaces map[string]bunDeps           `json:"workspaces"`
		Packages   map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal([]byte(stripJSONC(string(f.Content))), &raw); err != nil {
		return parseBunLockLines(f)
	}
	var g depGraph
	idx := map[string]int{}
	info := map[string]bunDeps{}
	for _, key := range sortedKeys(raw.Packages) {
		arr := raw.Packages[key]
		var spec string
		if len(arr) == 0 || json.Unmarshal(arr[0], &spec) != nil {
			continue
		}
		segs := bunSegments(key)
		name, ver := splitSpec(spec)
		p := Package{Name: name, Version: ver, InstallName: segs[len(segs)-1],
			InstallPath: "node_modules/" + strings.Join(segs, "/node_modules/")}
		var meta bunDeps
		for _, el := range arr[1:] {
			var s string
			if json.Unmarshal(el, &s) == nil {
				switch {
				case strings.HasPrefix(s, "sha512-") || strings.HasPrefix(s, "sha256-") || strings.HasPrefix(s, "sha1-"):
					p.Integrity = s
				case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
					p.ResolvedURL = s
				}
				continue
			}
			var m bunDeps
			if err := json.Unmarshal(el, &m); err == nil {
				meta = m
			}
		}
		p.Platform = meta.OS != nil || meta.CPU != nil
		switch {
		case strings.HasPrefix(ver, "workspace:"), strings.HasPrefix(ver, "file:"), strings.HasPrefix(ver, "link:"), ver == "root:":
			p.Local = true
		case strings.Contains(ver, ":"):
			p.ResolvedURL = ver
		}
		idx[key] = g.add(p)
		info[key] = meta
	}
	resolve := func(from []string, dep string) int {
		for i := len(from); i >= 0; i-- {
			k := dep
			if i > 0 {
				k = strings.Join(from[:i], "/") + "/" + dep
			}
			if n, ok := idx[k]; ok {
				return n
			}
		}
		return -1
	}
	for _, key := range sortedKeys(info) {
		m := info[key]
		for _, deps := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
			for _, d := range sortedKeys(deps) {
				g.link(idx[key], resolve(bunSegments(key), d))
			}
		}
	}
	var prod, dev []int
	for _, ws := range sortedKeys(raw.Workspaces) {
		m := raw.Workspaces[ws]
		for _, deps := range []map[string]string{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
			for _, d := range sortedKeys(deps) {
				prod = append(prod, resolve(nil, d))
			}
		}
		for _, d := range sortedKeys(m.DevDependencies) {
			dev = append(dev, resolve(nil, d))
		}
	}
	g.markRoots(prod, dev, true)
	return g.packages()
}

var reBunLine = regexp.MustCompile(`"[^"]+":\s*\["([^"]+)"`)

func parseBunLockLines(f Manifest) []Package {
	var g depGraph
	for _, m := range reBunLine.FindAllStringSubmatch(string(f.Content), -1) {
		name, ver := splitSpec(m[1])
		g.add(Package{Name: name, InstallName: name, Version: ver})
	}
	return g.packages()
}

type pnpmDeps struct {
	Dependencies         map[string]any `yaml:"dependencies"`
	DevDependencies      map[string]any `yaml:"devDependencies"`
	OptionalDependencies map[string]any `yaml:"optionalDependencies"`
}

type pnpmEntry struct {
	pnpmDeps   `yaml:",inline"`
	Name       string   `yaml:"name"`
	Version    string   `yaml:"version"`
	Dev        *bool    `yaml:"dev"`
	Optional   bool     `yaml:"optional"`
	OS         []string `yaml:"os"`
	CPU        []string `yaml:"cpu"`
	Build      bool     `yaml:"requiresBuild"`
	Resolution struct {
		Integrity string `yaml:"integrity"`
		Tarball   string `yaml:"tarball"`
	} `yaml:"resolution"`
}

// pnpmStripPeers removes "(peer@1)" (v6+) and "_peer@1" (v5) suffixes.
func pnpmStripPeers(s string) string {
	if i := strings.IndexByte(s, '('); i >= 0 {
		s = s[:i]
	}
	return s
}

func splitPNPMKey(key string) (string, string) {
	key = pnpmStripPeers(strings.TrimPrefix(key, "/"))
	start := 0
	if strings.HasPrefix(key, "@") {
		start = strings.Index(key, "/") + 1
		if start == 0 {
			return "", ""
		}
	}
	rest := key[start:]
	i := strings.IndexAny(rest, "@/")
	if i < 0 {
		return "", ""
	}
	ver := rest[i+1:]
	if rest[i] == '/' {
		ver, _, _ = strings.Cut(ver, "_")
	}
	return key[:start+i], ver
}

func parsePNPM(f Manifest) []Package {
	var raw struct {
		pnpmDeps  `yaml:",inline"`
		Importers map[string]pnpmDeps  `yaml:"importers"`
		Packages  map[string]pnpmEntry `yaml:"packages"`
		Snapshots map[string]pnpmEntry `yaml:"snapshots"`
	}
	if err := yaml.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	var g depGraph
	idx := map[string]int{}
	declaredDev := false
	for _, key := range sortedKeys(raw.Packages) {
		m := raw.Packages[key]
		name, ver := splitPNPMKey(key)
		if m.Name != "" {
			name = m.Name
		}
		if m.Version != "" {
			ver = m.Version
		}
		if name == "" || ver == "" {
			continue
		}
		k := name + "@" + ver
		if _, ok := idx[k]; ok {
			continue
		}
		p := Package{Name: name, InstallName: name, Version: ver, Optional: m.Optional, Integrity: m.Resolution.Integrity,
			ResolvedURL: m.Resolution.Tarball, Platform: len(m.OS)+len(m.CPU) > 0, HasInstallScript: m.Build}
		if m.Dev != nil {
			p.Dev, declaredDev = *m.Dev, true
		}
		idx[k] = g.add(p)
	}
	target := func(name string, v any) int {
		ver := ""
		switch t := v.(type) {
		case string:
			ver = t
		case map[string]any:
			ver, _ = t["version"].(string)
		}
		ver = pnpmStripPeers(ver)
		if ver == "" {
			return -1
		}
		ver0, _, _ := strings.Cut(ver, "_")
		if i, ok := idx[name+"@"+ver0]; ok {
			return i
		}
		if n, v2 := splitPNPMKey(ver); n != "" { // alias
			if i, ok := idx[n+"@"+v2]; ok {
				return i
			}
		}
		return -1
	}
	link := func(entries map[string]pnpmEntry) {
		for _, key := range sortedKeys(entries) {
			name, ver := splitPNPMKey(key)
			from, ok := idx[name+"@"+ver]
			if !ok {
				continue
			}
			for _, deps := range []map[string]any{entries[key].Dependencies, entries[key].OptionalDependencies} {
				for _, d := range sortedKeys(deps) {
					g.link(from, target(d, deps[d]))
				}
			}
		}
	}
	link(raw.Packages)
	link(raw.Snapshots)
	importers := raw.Importers
	if len(importers) == 0 {
		importers = map[string]pnpmDeps{".": raw.pnpmDeps}
	}
	var prod, dev []int
	for _, name := range sortedKeys(importers) {
		m := importers[name]
		for _, deps := range []map[string]any{m.Dependencies, m.OptionalDependencies} {
			for _, d := range sortedKeys(deps) {
				prod = append(prod, target(d, deps[d]))
			}
		}
		for _, d := range sortedKeys(m.DevDependencies) {
			dev = append(dev, target(d, m.DevDependencies[d]))
		}
	}
	g.markRoots(prod, dev, !declaredDev)
	return g.packages()
}

func unq(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

// parseYarn handles yarn v1 and Berry (YAML) lockfiles.
func parseYarn(f Manifest, prodRoots, devRoots [][2]string) []Package {
	var g depGraph
	specs := map[string]int{} // "name@range" -> node
	byName := map[string]int{}
	type want struct {
		from      int
		name, rng string
	}
	var wants []want
	if strings.Contains(string(f.Content), "__metadata:") {
		var raw map[string]struct {
			Version              string            `yaml:"version"`
			Resolution           string            `yaml:"resolution"`
			Checksum             string            `yaml:"checksum"`
			Dependencies         map[string]string `yaml:"dependencies"`
			OptionalDependencies map[string]string `yaml:"optionalDependencies"`
		}
		if err := yaml.Unmarshal(f.Content, &raw); err != nil {
			return nil
		}
		for _, key := range sortedKeys(raw) {
			e := raw[key]
			if key == "__metadata" {
				continue
			}
			install, _ := splitSpec(strings.TrimSpace(strings.Split(key, ",")[0]))
			name, ref := splitSpec(e.Resolution)
			if name == "" {
				name = install
			}
			p := Package{Name: name, InstallName: install, Version: e.Version, Integrity: e.Checksum}
			p.Local = strings.HasPrefix(ref, "workspace:") || strings.HasPrefix(ref, "portal:") || strings.HasPrefix(ref, "link:")
			if strings.Contains(ref, "http") || strings.Contains(ref, "git") {
				p.ResolvedURL = ref
			}
			n := g.add(p)
			for _, s := range strings.Split(key, ",") {
				sn, r := splitSpec(strings.TrimSpace(s))
				specs[sn+"@"+strings.TrimPrefix(r, "npm:")] = n
			}
			byName[install] = n
			for _, deps := range []map[string]string{e.Dependencies, e.OptionalDependencies} {
				for _, d := range sortedKeys(deps) {
					wants = append(wants, want{n, d, strings.TrimPrefix(deps[d], "npm:")})
				}
			}
		}
	} else {
		var cur []int
		inDeps := false
		var headers []string
		for _, line := range f.Lines {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !strings.HasPrefix(line, " ") {
				headers = headers[:0]
				for _, s := range strings.Split(strings.TrimSuffix(strings.TrimSpace(line), ":"), ",") {
					headers = append(headers, unq(s))
				}
				cur, inDeps = nil, false
				continue
			}
			trim := strings.TrimSpace(line)
			key, val, _ := strings.Cut(trim, " ")
			val = unq(val)
			if !strings.HasPrefix(line, "    ") {
				inDeps = trim == "dependencies:" || trim == "optionalDependencies:"
				switch {
				case key == "version" && len(headers) > 0:
					install, rng := splitSpec(headers[0])
					name := install
					if strings.HasPrefix(rng, "npm:") { // alias
						name, _ = splitSpec(strings.TrimPrefix(rng, "npm:"))
					}
					n := g.add(Package{Name: name, InstallName: install, Version: val})
					cur = []int{n}
					byName[install] = n
					for _, h := range headers {
						specs[h] = n
					}
				case key == "resolved" && len(cur) > 0:
					g.nodes[cur[0]].ResolvedURL = val
				case key == "integrity" && len(cur) > 0:
					g.nodes[cur[0]].Integrity = val
				}
				continue
			}
			if inDeps && len(cur) > 0 {
				wants = append(wants, want{cur[0], unq(key), val})
			}
		}
	}
	find := func(name, rng string) int {
		if i, ok := specs[name+"@"+strings.TrimPrefix(rng, "npm:")]; ok {
			return i
		}
		if i, ok := byName[name]; ok {
			return i
		}
		return -1
	}
	for _, w := range wants {
		g.link(w.from, find(w.name, w.rng))
	}
	var prod, dev []int
	for _, r := range prodRoots {
		prod = append(prod, find(r[0], r[1]))
	}
	for _, r := range devRoots {
		dev = append(dev, find(r[0], r[1]))
	}
	g.markRoots(prod, dev, true)
	return g.packages()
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
		switch {
		case c == '"':
			inStr = true
			b.WriteByte(c)
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			b.WriteByte('\n')
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
		case c == ',':
			// drop trailing commas outside strings
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\n' || s[j] == '\t' || s[j] == '\r') {
				j++
			}
			if j < len(s) && (s[j] == '}' || s[j] == ']') {
				continue
			}
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
