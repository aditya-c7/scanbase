package reach

import (
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/osv"
)

func f(rel, src string) File { return File{Rel: rel, Lines: strings.Split(src, "\n")} }

func vuln(p osv.Package) finding.Finding {
	return finding.Finding{RuleID: "osv.CVE-1", Category: finding.CatDependency, File: p.File, Snippet: p.Name + " " + p.Version, Dev: p.Dev}
}

func TestDevGuardNegationAndUnbracedIf(t *testing.T) {
	if DevOnlyLine("a.js", strings.Split("if (!import.meta.env.DEV) {\n  require('vite')\n}\n", "\n"), 2) {
		t.Fatal("negated DEV guard is production")
	}
	if DevOnlyLine("a.js", strings.Split("if (import.meta.env.DEV) console.log('dev');\nrequire('vite')\n", "\n"), 2) {
		t.Fatal("unbraced dev if must not hide the following import")
	}
	if !DevOnlyLine("a.js", strings.Split("if (import.meta.env.DEV) {\n  require('vite')\n}\n", "\n"), 2) {
		t.Fatal("braced DEV guard should hide the import")
	}
}

func TestTransitiveRolesAndSafeImports(t *testing.T) {
	mk := func(name string, direct bool, deps ...string) osv.Package {
		return osv.Package{Name: name, InstallName: name, Version: "1.0.0", Ecosystem: "npm", File: "package-lock.json", Lockfile: "package-lock.json", Direct: direct, Deps: deps}
	}
	pkgs := []osv.Package{
		mk("express", true, "ms@1.0.0"), mk("ms", false), mk("vite", true), mk("commented", false), mk("stringy", false), mk("orphan", false), mk("evil", false),
	}
	pkgs[2].Dev = true
	g := Build([]File{
		f("src/server.ts", "import express from 'express'\n// import x from 'commented'\nconst s = \"require('stringy')\"\n/* require('commented') */"),
		f("scripts/build-worker.mjs", "import { build } from 'vite'"),
	})
	var fs []finding.Finding
	for _, p := range pkgs {
		fs = append(fs, vuln(p))
	}
	fs[6].Malicious = true
	TagWithInventory(fs, g, pkgs)
	want := []finding.Reachability{finding.ReachReachable, finding.ReachPotentially, finding.ReachDevOnly, finding.ReachUnreachable, finding.ReachUnreachable, finding.ReachUnreachable, finding.ReachPotentially}
	for i, w := range want {
		if fs[i].Reachability != w {
			t.Errorf("%s: got %s want %s %v", fs[i].Snippet, fs[i].Reachability, w, fs[i].Evidence)
		}
	}
	if strings.Join(fs[1].DepPath, ">") != "express@1.0.0>ms@1.0.0" {
		t.Errorf("path=%v", fs[1].DepPath)
	}
	if fs[2].Scope != "build" {
		t.Errorf("scope=%s", fs[2].Scope)
	}
}

func TestClassifyFile(t *testing.T) {
	for p, want := range map[string]Role{
		"src/app.ts": RoleProd, "vite.config.ts": RoleBuild, "scripts/x.mjs": RoleBuild, "tailwind.config.js": RoleBuild,
		"tests/a.py": RoleTest, "src/a.test.ts": RoleTest, "pkg/a_test.go": RoleTest, "test_app.py": RoleTest, "docs/conf.py": RoleBuild,
	} {
		if got := ClassifyFile(p); got != want {
			t.Errorf("%s: %v want %v", p, got, want)
		}
	}
}

func TestPythonAndGoMapping(t *testing.T) {
	g := Build([]File{
		f("app.py", "import yaml, os\nfrom bs4 import BeautifulSoup\n\"\"\"\nimport fakepkg\n\"\"\""),
		f("main.go", "package main\nimport (\n  \"github.com/x/y/sub\"\n)"),
	})
	mk := func(name, eco, file string) osv.Package {
		return osv.Package{Name: name, InstallName: name, Version: "1", Ecosystem: eco, File: file, Lockfile: file, Direct: true}
	}
	pkgs := []osv.Package{mk("pyyaml", "PyPI", "uv.lock"), mk("beautifulsoup4", "PyPI", "uv.lock"), mk("fakepkg", "PyPI", "uv.lock"), mk("github.com/x/y", "Go", "go.mod")}
	var fs []finding.Finding
	for _, p := range pkgs {
		fs = append(fs, vuln(p))
	}
	fs = append(fs, vuln(pkgs[3]))
	fs[4].VulnImports = []string{"github.com/x/y/other"}
	TagWithInventory(fs, g, pkgs)
	want := []finding.Reachability{finding.ReachReachable, finding.ReachReachable, finding.ReachPotentially, finding.ReachReachable, finding.ReachPotentially}
	for i, w := range want {
		if fs[i].Reachability != w {
			t.Errorf("%d %s: got %s want %s %v", i, fs[i].Snippet, fs[i].Reachability, w, fs[i].Evidence)
		}
	}
}
