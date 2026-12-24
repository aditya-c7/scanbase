package cfgparse

import (
	"bytes"
	"strings"

	"gopkg.in/yaml.v3"
)

// Docs decodes every YAML document into its root node, keeping line numbers.
// Documents after a syntax error are dropped.
func Docs(src []byte) []*yaml.Node {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var out []*yaml.Node
	for len(out) < 200 {
		var n yaml.Node
		if err := dec.Decode(&n); err != nil {
			return out
		}
		if n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
			out = append(out, resolve(n.Content[0]))
		}
	}
	return out
}

func resolve(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 20; i++ {
		n = n.Alias
	}
	return n
}

// Pair is one mapping entry.
type Pair struct {
	Key  string
	Line int
	Val  *yaml.Node
}

// Pairs returns mapping entries in file order, expanding "<<" merge keys one level.
func Pairs(n *yaml.Node) []Pair {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	var out, merged []Pair
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], resolve(n.Content[i+1])
		if k.Value == "<<" {
			if v != nil && v.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(v.Content); j += 2 {
					merged = append(merged, Pair{v.Content[j].Value, v.Content[j].Line, resolve(v.Content[j+1])})
				}
			}
			continue
		}
		seen[k.Value] = true
		out = append(out, Pair{k.Value, k.Line, v})
	}
	for _, m := range merged {
		if !seen[m.Key] {
			seen[m.Key] = true
			out = append(out, m)
		}
	}
	return out
}

// Lookup returns the entry for key.
func Lookup(n *yaml.Node, key string) (Pair, bool) {
	for _, p := range Pairs(n) {
		if p.Key == key {
			return p, true
		}
	}
	return Pair{}, false
}

// Get walks nested mapping keys.
func Get(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		p, ok := Lookup(n, k)
		if !ok {
			return nil
		}
		n = p.Val
	}
	return n
}

// Items returns sequence members.
func Items(n *yaml.Node) []*yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	out := make([]*yaml.Node, 0, len(n.Content))
	for _, c := range n.Content {
		out = append(out, resolve(c))
	}
	return out
}

// Str returns a scalar value or "".
func Str(n *yaml.Node) string {
	n = resolve(n)
	if n == nil || n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return ""
	}
	return n.Value
}

// True reports a YAML truthy scalar.
func True(n *yaml.Node) bool {
	s := strings.ToLower(Str(n))
	return s == "true" || s == "yes" || s == "on"
}

// False reports an explicit false scalar.
func False(n *yaml.Node) bool {
	s := strings.ToLower(Str(n))
	return s == "false" || s == "no" || s == "off"
}
