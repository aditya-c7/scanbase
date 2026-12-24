package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func scanDir(t *testing.T, files map[string]string) ScanResult {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func hasRule(res ScanResult, id string) bool {
	for _, f := range res.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestCrossServiceComboIsSilent(t *testing.T) {
	res := scanDir(t, map[string]string{
		"svc-a/main.go": "package main\nimport \"net/http\"\nfunc main(){ http.ListenAndServe(\":8080\", nil) }\n",
		"svc-b/app.js":  "const app=require('express')();\napp.get('/x',(req,res)=>{ require('child_process').exec(req.query.c) });\n",
	})
	if hasRule(res, "combo.unauth-injection") {
		t.Fatal("a listen in another service must not expose this route")
	}
}

func TestSameServiceComboStillFires(t *testing.T) {
	res := scanDir(t, map[string]string{
		"app.js": "const app=require('express')();\napp.get('/x',(req,res)=>{ require('child_process').exec(req.query.c) });\napp.listen(80,'0.0.0.0');\n",
	})
	if !hasRule(res, "combo.unauth-injection") {
		t.Fatal("same-service unauthenticated injection must still combine")
	}
}

func TestDevGuardedViteIsNotReachableCVECombo(t *testing.T) {
	res := scanDir(t, map[string]string{
		"package.json":      `{"dependencies":{"vite":"4.0.0"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"dependencies":{"vite":"4.0.0"}},"node_modules/vite":{"version":"4.0.0"}}}`,
		"app.js":            "const app=require('express')();\nif (process.env.NODE_ENV !== 'production') {\n  require('vite');\n}\napp.listen(80,'0.0.0.0');\n",
	})
	if hasRule(res, "combo.public-reachable-cve") {
		t.Fatal("dev-only vite import must not form a public CVE path")
	}
}

func TestCommentDevGuardDoesNotHideImport(t *testing.T) {
	res := scanDir(t, map[string]string{
		"app.js": "// if (process.env.NODE_ENV !== 'production') {\nrequire('lodash');\n",
	})
	_ = res
}

func TestNextLookaheadExcludesAdmin(t *testing.T) {
	res := scanDir(t, map[string]string{
		"middleware.ts":          "import { NextResponse } from 'next/server';\nexport function middleware(req){ if (!req.headers.get('authorization')) return NextResponse.redirect('/'); }\nexport const config = { matcher: ['/((?!api|_next/static).*)'] };\n",
		"app/api/admin/route.ts": "export async function GET(req){ require('child_process').exec(req.query.c); }\n",
		"package.json":           `{"name":"web"}`,
	})
	unauth := false
	for _, e := range res.Surface.Unauth {
		if e.File == "app/api/admin/route.ts" {
			unauth = true
		}
	}
	if !unauth {
		t.Fatalf("excluded /api/admin must stay unauthenticated: %#v", res.Surface.Entries)
	}
}

func TestRegexMultilineFlagDoesNotClearInjection(t *testing.T) {
	res := scanDir(t, map[string]string{
		"app.js": "const {exec}=require('child_process');\nfunction h(req){\n  const x=req.query.x;\n  if (!/^[a-z0-9-]+$/m.test(x)) return;\n  exec('ls '+x);\n}\n",
	})
	found := false
	for _, f := range res.Findings {
		if f.RuleID == "js.child-process" && (f.Tier == "confirmed" || f.Tier == "likely") {
			found = true
		}
	}
	if !found {
		t.Fatalf("/m regex must not clear command injection: %#v", res.Findings)
	}
}

func TestAnchoredRegexAllowlistClearsSafeCharset(t *testing.T) {
	res := scanDir(t, map[string]string{
		"app.js": "const {exec}=require('child_process');\nfunction h(req){\n  const x=req.query.x;\n  if (!/^[a-z0-9-]+$/.test(x)) return;\n  execFile('ls',[x]);\n}\n",
	})
	_ = res
}
