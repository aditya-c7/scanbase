package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

func man(rel, content string) Manifest {
	return Manifest{Path: rel, Rel: rel, Content: []byte(content)}
}

func find(t *testing.T, ps []Package, name string) Package {
	t.Helper()
	for _, p := range ps {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("package %s not found in %#v", name, ps)
	return Package{}
}

const testNPMLock = `{"lockfileVersion":3,"packages":{
"":{"dependencies":{"express":"^4"},"devDependencies":{"typescript":"5"}},
"node_modules/express":{"version":"4.21.2","dependencies":{"ms":"2"},"resolved":"https://registry.npmjs.org/express/-/express-4.21.2.tgz","integrity":"sha512-AAAA"},
"node_modules/ms":{"version":"2.0.0"},
"node_modules/express/node_modules/ms":{"version":"2.1.3"},
"node_modules/typescript":{"version":"5.6.0","dev":true},
"node_modules/@rolldown/binding-linux":{"version":"1.0.0","optional":true,"os":["linux"]}
}}`

const testBunLock = `{
 "lockfileVersion": 1,
 "workspaces": {"": {"dependencies": {"express": "^4"}, "devDependencies": {"typescript": "5"}}},
 "packages": {
  "express": ["express@4.21.2", "", {"dependencies": {"ms": "2"}}, "sha512-BBBB"],
  "ms": ["ms@2.0.0", "", {}, ""],
  "express/ms": ["ms@2.1.3", "", {}, ""],
  "typescript": ["typescript@5.7.0", "", {}, ""],
  "@rolldown/binding-linux": ["@rolldown/binding-linux@1.0.1", "", {"os": "linux"}, ""],
 }
}`

func TestDeterministicAndGroupedDrift(t *testing.T) {
	files := []Manifest{man("package-lock.json", testNPMLock), man("bun.lock", testBunLock), man("web/package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/ms":{"version":"9.9.9"}}}`)}
	first := ResolveInventory(files)
	for i := 0; i < 10; i++ {
		files[0], files[1] = files[1], files[0]
		if again := ResolveInventory(files); !reflect.DeepEqual(first, again) {
			t.Fatalf("run %d differs:\n%#v\n%#v", i, first, again)
		}
	}
	if len(first.Drifts) != 1 {
		t.Fatalf("want one grouped drift, got %#v", first.Drifts)
	}
	d := first.Drifts[0]
	// nested duplicate ms versions agree as sets; the platform binary is set aside
	if len(d.Items) != 1 || d.Items[0].Name != "typescript" || d.PlatformOnly != 1 || !d.Items[0].Direct {
		t.Fatalf("drift=%#v", d)
	}
	for _, p := range first.Packages {
		if p.LockDir == "." && p.Lockfile != "package-lock.json" {
			t.Fatalf("secondary lockfile leaked into inventory: %#v", p)
		}
	}
	e := find(t, first.Packages, "express")
	if !e.Direct || e.Dev || e.Integrity != "sha512-AAAA" || e.ResolvedURL == "" || !reflect.DeepEqual(e.Deps, []string{"ms@2.1.3"}) {
		t.Fatalf("express=%#v", e)
	}
	if !find(t, first.Packages, "typescript").Dev {
		t.Fatal("typescript should be dev")
	}
	bun := ResolveInventory(files[:0:0])
	bun = ResolveInventory([]Manifest{man("bun.lock", testBunLock)})
	if !find(t, bun.Packages, "typescript").Dev || find(t, bun.Packages, "express").Dev {
		t.Fatalf("bun dev flags: %#v", bun.Packages)
	}
}

func TestUVCargoGemGoPipfile(t *testing.T) {
	uv := ResolveInventory([]Manifest{man("uv.lock", `version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "Flask" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[[package]]
name = "flask"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "click" }]

[[package]]
name = "click"
version = "8.1.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.0.0"
source = { registry = "https://pypi.org/simple" }
`)}).Packages
	if len(uv) != 3 || !find(t, uv, "flask").Direct || !find(t, uv, "pytest").Dev || find(t, uv, "click").Dev {
		t.Fatalf("uv=%#v", uv)
	}
	if !reflect.DeepEqual(find(t, uv, "flask").Deps, []string{"click@8.1.7"}) {
		t.Fatalf("uv edges=%#v", find(t, uv, "flask"))
	}

	cargo := ResolveInventory([]Manifest{man("Cargo.lock", `[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "serde",
 "mockall",
]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ab"
dependencies = [
 "serde_derive 1.0.200",
]

[[package]]
name = "serde_derive"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "mockall"
version = "0.12.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
`), man("Cargo.toml", "[dependencies]\nserde = \"1\"\n[dev-dependencies]\nmockall = \"0.12\"\n")}).Packages
	if len(cargo) != 3 || !find(t, cargo, "mockall").Dev || find(t, cargo, "serde_derive").Dev || len(find(t, cargo, "serde").Deps) != 1 || find(t, cargo, "serde").Ecosystem != "crates.io" {
		t.Fatalf("cargo=%#v", cargo)
	}

	gem := ResolveInventory([]Manifest{man("Gemfile.lock", `GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.4-x86_64-linux)
      racc (~> 1.4)
    racc (1.7.1)
    rspec (3.12.0)

PLATFORMS
  x86_64-linux

DEPENDENCIES
  nokogiri
  rspec
`), man("Gemfile", "gem 'nokogiri'\ngroup :test do\n  gem 'rspec'\nend\n")}).Packages
	if n := find(t, gem, "nokogiri"); n.Version != "1.15.4" || !reflect.DeepEqual(n.Deps, []string{"racc@1.7.1"}) || !find(t, gem, "rspec").Dev {
		t.Fatalf("gem=%#v", gem)
	}

	gosum := ResolveInventory([]Manifest{man("go.sum", "github.com/a/b v1.2.0 h1:x=\ngithub.com/a/b v1.10.0 h1:y=\ngithub.com/a/b v1.10.0/go.mod h1:z=\n")}).Packages
	if len(gosum) != 1 || gosum[0].Version != "v1.10.0" || gosum[0].Integrity != "h1:y=" {
		t.Fatalf("gosum=%#v", gosum)
	}
	gomod := ResolveInventory([]Manifest{man("go.mod", "module x\nrequire (\n github.com/a/b v1.2.0\n github.com/c/d v0.1.0 // indirect\n)\n"), man("go.sum", "github.com/a/b v1.2.0 h1:q=\ngithub.com/old/dep v1.0.0 h1:r=\n")}).Packages
	if len(gomod) != 2 || find(t, gomod, "github.com/a/b").Integrity != "h1:q=" || find(t, gomod, "github.com/c/d").Direct {
		t.Fatalf("gomod=%#v", gomod)
	}

	pip := ResolveInventory([]Manifest{man("Pipfile.lock", `{"default":{"Django":{"version":"==4.2.0","hashes":["sha256:aa"]}},"develop":{"pytest":{"version":"==8.0.0"}}}`)}).Packages
	if len(pip) != 2 || find(t, pip, "django").Version != "4.2.0" || !find(t, pip, "pytest").Dev {
		t.Fatalf("pipfile=%#v", pip)
	}
}

func TestYarnAndPNPM(t *testing.T) {
	pj := man("package.json", `{"dependencies":{"express":"^4.0.0"},"devDependencies":{"tsx":"^4"}}`)
	v1 := "express@^4.0.0:\n  version \"4.21.2\"\n  resolved \"https://registry.yarnpkg.com/express/-/express-4.21.2.tgz\"\n  integrity sha512-AA\n  dependencies:\n    ms \"2.1.3\"\n\nms@2.1.3:\n  version \"2.1.3\"\n\ntsx@^4:\n  version \"4.1.0\"\n"
	berry := `__metadata:
  version: 8
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
"express@npm:^4.0.0":
  version: 4.21.2
  resolution: "express@npm:4.21.2"
  dependencies:
    ms: "npm:2.1.3"
  checksum: 10c0/ab
"ms@npm:2.1.3":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
"tsx@npm:^4":
  version: 4.1.0
  resolution: "tsx@npm:4.1.0"
`
	pnpm := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express: {specifier: ^4.0.0, version: 4.21.2}
    devDependencies:
      tsx: {specifier: ^4, version: 4.1.0}
packages:
  express@4.21.2: {resolution: {integrity: sha512-AA}}
  ms@2.1.3: {resolution: {integrity: sha512-BB}}
  tsx@4.1.0: {resolution: {integrity: sha512-CC}}
snapshots:
  express@4.21.2:
    dependencies:
      ms: 2.1.3
  ms@2.1.3: {}
  tsx@4.1.0: {}
`
	for name, files := range map[string][]Manifest{
		"yarn1": {pj, man("yarn.lock", v1)},
		"berry": {pj, man("yarn.lock", berry)},
		"pnpm":  {pj, man("pnpm-lock.yaml", pnpm)},
	} {
		ps := ResolveInventory(files).Packages
		e := find(t, ps, "express")
		if len(ps) != 3 || e.Dev || !e.Direct || !find(t, ps, "tsx").Dev || find(t, ps, "ms").Dev || !reflect.DeepEqual(e.Deps, []string{"ms@2.1.3"}) {
			t.Fatalf("%s: %#v", name, ps)
		}
	}
}

func TestManifestFallbackPerProject(t *testing.T) {
	inv := ResolveInventory([]Manifest{
		man("uv.lock", "[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\n"),
		man("examples/celery/requirements.txt", "celery==4.0.0\n"),
		man("tool/package.json", `{"dependencies":{"lodash":"4.17.20"}}`),
		man("requirements.txt", "django==1.0\n"),
	})
	var names []string
	for _, p := range inv.Packages {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "flask,lodash" {
		t.Fatalf("names=%v", names)
	}
}

func TestPaginationHydrationFixedVersion(t *testing.T) {
	var batches, details atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			batches.Add(1)
			var req queryBatchReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			res := queryResult{Vulns: []vulnRecord{{ID: "GHSA-aaaa", Modified: "1"}}, NextPageToken: "p2"}
			if req.Queries[0].PageToken == "p2" {
				res = queryResult{Vulns: []vulnRecord{{ID: "GHSA-bbbb", Modified: "1"}}}
			}
			json.NewEncoder(w).Encode(queryBatchResp{Results: []queryResult{res}})
			return
		}
		details.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		fmt.Fprintf(w, `{"id":%q,"modified":"1","summary":"s","aliases":["CVE-2024-%d"],"affected":[
{"package":{"name":"other","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.0.0"}]}]},
{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.0.0"},{"introduced":"4.0.0"},{"fixed":"4.17.21"}]}]}]}`, id, len(id))
	}))
	defer srv.Close()
	dir := t.TempDir()
	c := &Client{HTTP: srv.Client(), Endpoint: srv.URL + "/v1/querybatch", CacheDir: dir}
	pk := []Package{{Name: "lodash", Version: "4.17.20", Ecosystem: "npm", File: "package-lock.json"}}
	fs, err := c.Audit(context.Background(), pk)
	if err != nil {
		t.Fatal(err)
	}
	if batches.Load() != 2 || details.Load() != 2 || len(fs) == 0 {
		t.Fatalf("batches=%d details=%d fs=%#v", batches.Load(), details.Load(), fs)
	}
	for _, f := range fs {
		if f.FixDiff != "4.17.21" {
			t.Fatalf("fixed version taken from the wrong package or range: %q", f.FixDiff)
		}
	}
	if _, err := c.Audit(context.Background(), pk); err != nil || details.Load() != 2 {
		t.Fatalf("second run should use the advisory cache: %d %v", details.Load(), err)
	}
	off := &Client{Endpoint: "http://127.0.0.1:1/v1/querybatch", CacheDir: dir, Offline: true}
	cached, err := off.Audit(context.Background(), pk)
	if err == nil || len(cached) != len(fs) {
		t.Fatalf("offline should return cached findings with a warning: %v %d", err, len(cached))
	}
}

func TestEPSSAndKEVEnrichment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			fmt.Fprint(w, `{"catalogVersion":"x","vulnerabilities":[{"cveID":"CVE-1","dateAdded":"2026-01-01","knownRansomwareCampaignUse":"Known"}]}`)
			return
		}
		fmt.Fprint(w, `{"status":"OK","data":[{"cve":"CVE-1","epss":"0.91","percentile":"0.998","date":"2026-12-23"}]}`)
	}))
	dir := t.TempDir()
	in := &Intel{HTTP: srv.Client(), EPSSURL: srv.URL + "/epss", KEVURL: srv.URL + "/kev", CacheDir: dir}
	fs := []finding.Finding{{RuleID: "osv.CVE-1", CVEs: []string{"CVE-1"}}, {RuleID: "osv.CVE-2", CVEs: []string{"CVE-2"}}}
	if w := in.Enrich(context.Background(), fs); len(w) != 0 {
		t.Fatal(w)
	}
	if fs[0].EPSS == nil || *fs[0].EPSS != 0.91 || !fs[0].KEV || !fs[0].Ransomware || fs[1].EPSS != nil || fs[1].KEV {
		t.Fatalf("%#v", fs)
	}
	srv.Close()
	// offline with a warm cache, then with no cache at all
	again := []finding.Finding{{CVEs: []string{"CVE-1"}}}
	in.Offline = true
	in.Enrich(context.Background(), again)
	if !again[0].KEV || again[0].EPSS == nil {
		t.Fatalf("cache not used: %#v", again[0])
	}
	cold := []finding.Finding{{CVEs: []string{"CVE-1"}}}
	bad := &Intel{EPSSURL: srv.URL, KEVURL: srv.URL, CacheDir: t.TempDir()}
	if w := bad.Enrich(context.Background(), cold); len(w) != 2 || cold[0].KEV || !strings.Contains(strings.Join(cold[0].Evidence, " "), "KEV status unknown") {
		t.Fatalf("offline fallback: %v %#v", w, cold[0])
	}
}

func TestScoreDependency(t *testing.T) {
	e := func(v float64) *float64 { return &v }
	cases := []struct {
		f    finding.Finding
		want int
	}{
		{finding.Finding{CVSS: 9.8, KEV: true, Reachability: finding.ReachReachable}, 920},
		{finding.Finding{CVSS: 8.2, EPSS: e(0.9), Reachability: finding.ReachReachable}, 803},
		{finding.Finding{CVSS: 9.8, EPSS: e(0.02), Reachability: finding.ReachPotentially, DepPath: []string{"a", "b"}}, 585},
		{finding.Finding{CVSS: 7.5, EPSS: e(0.1), Reachability: finding.ReachDevOnly}, 350},
		{finding.Finding{CVSS: 9.8, EPSS: e(0.3), Reachability: finding.ReachUnreachable}, 250},
	}
	for i, c := range cases {
		if got := finding.ScoreDependency(c.f); got < c.want-1 || got > c.want+1 {
			t.Errorf("case %d: got %d want %d", i, got, c.want)
		}
	}
}
