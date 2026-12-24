package osv

import (
	"sort"
)

// depGraph is the parser-side dependency graph before it is flattened to packages.
type depGraph struct {
	nodes []Package
	edges [][]int
}

func (g *depGraph) add(p Package) int {
	g.nodes = append(g.nodes, p)
	g.edges = append(g.edges, nil)
	return len(g.nodes) - 1
}

func (g *depGraph) link(from, to int) {
	if from >= 0 && to >= 0 && from != to {
		g.edges[from] = append(g.edges[from], to)
	}
}

func (g *depGraph) reach(roots []int) []bool {
	seen := make([]bool, len(g.nodes))
	queue := append([]int(nil), roots...)
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if n < 0 || seen[n] {
			continue
		}
		seen[n] = true
		queue = append(queue, g.edges[n]...)
	}
	return seen
}

// markRoots marks direct dependencies. When computeDev is set, packages reachable
// only from dev roots are flagged Dev (formats that do not record it themselves).
func (g *depGraph) markRoots(prod, dev []int, computeDev bool) {
	for _, list := range [][]int{prod, dev} {
		for _, i := range list {
			if i >= 0 {
				g.nodes[i].Direct = true
			}
		}
	}
	if !computeDev || len(dev) == 0 {
		return
	}
	p, d := g.reach(prod), g.reach(dev)
	for i := range g.nodes {
		if d[i] && !p[i] {
			g.nodes[i].Dev = true
		}
	}
}

// packages merges duplicate name@version entries and returns sorted packages with edges.
func (g *depGraph) packages() []Package {
	byKey := map[string]*Package{}
	deps := map[string]map[string]bool{}
	for i, n := range g.nodes {
		if n.Name == "" || n.Version == "" || n.Local {
			continue
		}
		k := n.Key()
		cur := byKey[k]
		if cur == nil {
			c := n
			byKey[k] = &c
			deps[k] = map[string]bool{}
		} else {
			cur.Dev = cur.Dev && n.Dev
			cur.Optional = cur.Optional && n.Optional
			cur.Direct = cur.Direct || n.Direct
			cur.Platform = cur.Platform || n.Platform
			cur.HasInstallScript = cur.HasInstallScript || n.HasInstallScript
			if cur.Integrity == "" {
				cur.Integrity = n.Integrity
			}
			if cur.ResolvedURL == "" {
				cur.ResolvedURL = n.ResolvedURL
			}
			if n.InstallName < cur.InstallName {
				cur.InstallName = n.InstallName
			}
			if n.InstallPath != "" && (cur.InstallPath == "" || n.InstallPath < cur.InstallPath) {
				cur.InstallPath = n.InstallPath
			}
		}
		for _, t := range g.edges[i] {
			if tn := g.nodes[t]; tn.Version != "" && !tn.Local && tn.Key() != k {
				deps[k][tn.Key()] = true
			}
		}
	}
	keys := sortedKeys(byKey)
	out := make([]Package, 0, len(keys))
	for _, k := range keys {
		p := *byKey[k]
		p.Deps = sortedKeys(deps[k])
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
