// Package sbom writes a CycloneDX 1.6 JSON bill of materials from the parsed
// lockfile inventory. It never needs the network.
package sbom

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/osv"
)

// Options controls SBOM generation.
type Options struct {
	Name        string // root component name
	Version     string // root component version
	ToolVersion string
	Timestamp   time.Time // zero means now
	// Stable omits the timestamp and derives the serial number from the content.
	Stable bool
	// ExcludeDev drops development-only packages instead of marking them excluded.
	ExcludeDev bool
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Scope      string     `json:"scope,omitempty"`
	Hashes     []hash     `json:"hashes,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type metadata struct {
	Timestamp string `json:"timestamp,omitempty"`
	Tools     struct {
		Components []component `json:"components"`
	} `json:"tools"`
	Component component `json:"component"`
}

type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

// PURL returns the package URL of a package.
func PURL(p osv.Package) string {
	esc := func(s string) string { return strings.ReplaceAll(url.PathEscape(s), "@", "%40") }
	path := func(s string) string {
		parts := strings.Split(s, "/")
		for i := range parts {
			parts[i] = esc(parts[i])
		}
		return strings.Join(parts, "/")
	}
	typ, name := "generic", p.Name
	switch p.Ecosystem {
	case "npm":
		typ = "npm"
	case "PyPI":
		typ, name = "pypi", osv.NormalizePyPI(p.Name)
	case "Go":
		typ = "golang"
	case "crates.io":
		typ = "cargo"
	case "RubyGems":
		typ = "gem"
	}
	out := "pkg:" + typ + "/" + path(name)
	if p.Version != "" {
		out += "@" + esc(p.Version)
	}
	return out
}

// hashesOf converts lockfile integrity strings. Go h1 sums are directory hashes
// and are not reported as file hashes.
func hashesOf(integrity string) []hash {
	var out []hash
	algs := map[string]struct {
		name string
		size int
	}{"sha1": {"SHA-1", 20}, "sha256": {"SHA-256", 32}, "sha384": {"SHA-384", 48}, "sha512": {"SHA-512", 64}}
	for _, part := range strings.Fields(integrity) {
		if a, b64, ok := strings.Cut(part, "-"); ok {
			if alg, known := algs[a]; known {
				if raw, err := base64.StdEncoding.DecodeString(b64); err == nil && len(raw) == alg.size {
					out = append(out, hash{alg.name, hex.EncodeToString(raw)})
				}
			}
			continue
		}
		a, h, ok := strings.Cut(part, ":")
		if !ok { // Cargo checksums are bare sha256 hex
			a, h = "sha256", part
		}
		if alg, known := algs[a]; known {
			if raw, err := hex.DecodeString(h); err == nil && len(raw) == alg.size {
				out = append(out, hash{alg.name, strings.ToLower(h)})
			}
		}
	}
	return out
}

// GenerateCycloneDX renders packages as a CycloneDX 1.6 JSON document.
func GenerateCycloneDX(pkgs []osv.Package, opts Options) ([]byte, error) {
	if opts.Name == "" {
		opts.Name = "application"
	}
	sorted := append([]osv.Package(nil), pkgs...)
	osv.SortPackages(sorted)

	comps := map[string]*component{}
	nonDev := map[string]bool{}
	required := map[string]bool{}
	edges := map[string]map[string]bool{"root": {}}
	// Dependency keys are local to one inventory.
	local := map[string]string{}
	inv := func(p osv.Package) string { return p.LockDir + "|" + p.Ecosystem + "|" }
	for _, p := range sorted {
		if p.Name == "" || (opts.ExcludeDev && p.Dev) {
			continue
		}
		ref := PURL(p)
		local[inv(p)+p.Key()] = ref
		if comps[ref] == nil {
			c := &component{Type: "library", BOMRef: ref, Name: p.Name, Version: p.Version, PURL: ref, Hashes: hashesOf(p.Integrity)}
			c.Properties = []property{{"scanbase:direct", fmt.Sprint(p.Direct)}}
			if p.Lockfile != "" {
				c.Properties = append(c.Properties, property{"scanbase:lockfile", strings.TrimPrefix(p.LockDir+"/"+p.Lockfile, "./")})
			}
			if p.Ecosystem == "Go" && p.Integrity != "" {
				c.Properties = append(c.Properties, property{"scanbase:gosum", p.Integrity})
			}
			comps[ref] = c
			edges[ref] = map[string]bool{}
		}
		if !p.Dev {
			nonDev[ref] = true
			required[ref] = required[ref] || !p.Optional
		}
		if p.Direct {
			edges["root"][ref] = true
		}
	}
	for _, p := range sorted {
		from, ok := local[inv(p)+p.Key()]
		if !ok {
			continue
		}
		for _, d := range p.Deps {
			if to, ok := local[inv(p)+d]; ok && to != from {
				edges[from][to] = true
			}
		}
	}

	keys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	doc := bom{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: []component{}}
	doc.Metadata.Tools.Components = []component{{Type: "application", BOMRef: "tool:scanbase", Name: "scanbase", Version: opts.ToolVersion}}
	doc.Metadata.Component = component{Type: "application", BOMRef: "root", Name: opts.Name, Version: opts.Version}
	refs := make([]string, 0, len(comps))
	for ref := range comps {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	doc.Dependencies = []dependency{{Ref: "root", DependsOn: keys(edges["root"])}}
	for _, ref := range refs {
		c := comps[ref]
		switch {
		case !nonDev[ref]:
			c.Scope = "excluded"
		case !required[ref]:
			c.Scope = "optional"
		default:
			c.Scope = "required"
		}
		doc.Components = append(doc.Components, *c)
		doc.Dependencies = append(doc.Dependencies, dependency{Ref: ref, DependsOn: keys(edges[ref])})
	}

	var seed [16]byte
	if opts.Stable {
		b, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		copy(seed[:], sum[:16])
	} else {
		if _, err := rand.Read(seed[:]); err != nil {
			return nil, err
		}
		ts := opts.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		doc.Metadata.Timestamp = ts.UTC().Format(time.RFC3339)
	}
	seed[6] = seed[6]&0x0f | 0x40
	seed[8] = seed[8]&0x3f | 0x80
	doc.SerialNumber = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", seed[0:4], seed[4:6], seed[6:8], seed[8:10], seed[10:])
	return json.MarshalIndent(doc, "", "  ")
}
