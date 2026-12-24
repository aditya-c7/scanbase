package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitDo(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func initScanRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitDo(t, dir, "init")
	gitDo(t, dir, "config", "user.email", "t@t")
	gitDo(t, dir, "config", "user.name", "t")
	gitDo(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func writeRel(t *testing.T, dir, rel, body string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func commitAll(t *testing.T, dir, msg string) {
	t.Helper()
	gitDo(t, dir, "add", "-A")
	gitDo(t, dir, "commit", "-m", msg)
}

func TestGateSanitizerRemovalIsNew(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "app.js", "const {exec}=require('child_process');\nconst app=require('express')();\napp.get('/x',(req,res)=>{\n  let d=req.query.d;\n  d=parseInt(d,10);\n  exec('ls '+d);\n});\napp.listen(80);\n")
	commitAll(t, dir, "safe")
	writeRel(t, dir, "app.js", "const {exec}=require('child_process');\nconst app=require('express')();\napp.get('/x',(req,res)=>{\n  let d=req.query.d;\n  exec('ls '+d);\n});\napp.listen(80);\n")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if (strings.Contains(f.RuleID, "child-process") || strings.Contains(f.RuleID, "exec") || f.RuleID == "combo.unauth-injection") && f.Tier == "confirmed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("removing a sanitizer must surface the injection, got %#v", res.Findings)
	}
}

func TestGateAuthMiddlewareRemovalIsNew(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "server.js", "const app=require('express')();\nfunction auth(req,res,next){next()}\napp.get('/admin', auth, (req,res)=>{ require('child_process').exec(req.query.c) });\napp.listen(80,'0.0.0.0');\n")
	commitAll(t, dir, "auth")
	writeRel(t, dir, "server.js", "const app=require('express')();\napp.get('/admin', (req,res)=>{ require('child_process').exec(req.query.c) });\napp.listen(80,'0.0.0.0');\n")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("removing auth middleware must not hide the handler finding")
	}
}

func TestGateMovedIgnoreDoesNotHideNewSink(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "a.js", "const {exec}=require('child_process');\nfunction old(req){\n  // scanbase-ignore js.child-process -- legacy\n  exec('ls '+req.query.x);\n}\n")
	commitAll(t, dir, "ignored")
	writeRel(t, dir, "a.js", "const {exec}=require('child_process');\nfunction neu(req){\n  // scanbase-ignore js.child-process -- legacy\n  exec('rm -rf '+req.query.new);\n}\n")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.RuleID == "js.child-process" && f.Tier != "suppressed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("moved ignore must not suppress a new sink: %#v", res.Findings)
	}
}

func TestGateAddedIgnoreOnExistingFindingIsNotNew(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "a.js", "const {exec}=require('child_process');\nfunction h(req){\n  exec('ls '+req.query.x);\n}\n")
	commitAll(t, dir, "open")
	writeRel(t, dir, "a.js", "const {exec}=require('child_process');\nfunction h(req){\n  // scanbase-ignore js.child-process -- accepted later\n  exec('ls '+req.query.x);\n}\n")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.RuleID == "js.child-process" {
			t.Fatalf("suppressing a pre-existing finding must not fail the gate: %#v", res.Findings)
		}
	}
}

func TestUnchangedSuppressedFindingIsNotNew(t *testing.T) {
	base := Finding{RuleID: "js.child-process", File: "a.js", Snippet: "exec('ls '+req.query.x);", EnclosingSymbol: "h", Severity: SeverityCritical, Tier: "suppressed"}
	head := base
	if got := NewFindings([]Finding{base}, []Finding{head}, nil); len(got) != 0 {
		t.Fatalf("unchanged suppressed finding must not be new: %#v", got)
	}
}

func TestGateUnrelatedIgnoreDoesNotRevealOld(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "a.js", "const {exec}=require('child_process');\nfunction h(req){\n  // scanbase-ignore js.child-process -- accepted\n  exec('ls '+req.query.x);\n}\n")
	commitAll(t, dir, "ignored")
	writeRel(t, dir, "a.js", "const {exec}=require('child_process');\nfunction h(req){\n  // scanbase-ignore js.child-process -- accepted\n  exec('ls '+req.query.x);\n}\n// scanbase-ignore js.eval -- unrelated\n")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.RuleID == "js.child-process" && f.Tier != "suppressed" {
			t.Fatalf("unrelated ignore must not reveal the old finding: %#v", res.Findings)
		}
	}
}

func TestGateUnchangedBranchReportsZeroNew(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "a.go", "package a\nfunc A() {}\n")
	commitAll(t, dir, "init")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("unchanged branch reported findings: %#v", res.Findings)
	}
}

func TestGateRenameReportsZeroNew(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "a.js", "const {exec}=require('child_process');\nfunction h(req){ exec('ls '+req.query.x); }\n")
	commitAll(t, dir, "init")
	if err := os.Rename(filepath.Join(dir, "a.js"), filepath.Join(dir, "b.js")); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.RuleID == "js.child-process" {
			t.Fatalf("pure rename must not report the finding as new: %#v", res.Findings)
		}
	}
}

func TestEmptyScanIsIncomplete(t *testing.T) {
	dir := t.TempDir()
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsIncomplete() {
		t.Fatal("empty scan must be incomplete")
	}
}

func TestOversizeFileIsIncomplete(t *testing.T) {
	dir := t.TempDir()
	writeRel(t, dir, "ok.go", "package a\n")
	writeRel(t, dir, "big.js", strings.Repeat("a", (5<<20)+10))
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsIncomplete() {
		t.Fatal("oversize source must mark the scan incomplete")
	}
}

func TestOfflineOSVCacheMissIsIncomplete(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("HOME", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	dir := t.TempDir()
	writeRel(t, dir, "package.json", `{"dependencies":{"lodash":"4.17.4"}}`)
	writeRel(t, dir, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.4"}},"node_modules/lodash":{"version":"4.17.4"}}}`)
	res, err := Scan(ScanOptions{Root: dir, OSV: true, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsIncomplete() {
		t.Fatalf("offline OSV cache miss must be incomplete: %#v", res)
	}
}

func TestBrokenLockfileIsIncomplete(t *testing.T) {
	dir := t.TempDir()
	writeRel(t, dir, "app.js", "console.log(1)\n")
	writeRel(t, dir, "package-lock.json", `{not json`)
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsIncomplete() {
		t.Fatal("lockfile parse error must be incomplete")
	}
}

func TestTrackedBinIsScanned(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "bin/app.js", "const {exec}=require('child_process');\nexec('ls '+process.argv[2]);\n")
	commitAll(t, dir, "bin")
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if res.Files == 0 {
		t.Fatal("tracked files under bin/ must be scanned")
	}
}

func TestUnchangedDiffKeepsTrackedBinFindings(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "bin/app.js", "const {exec}=require('child_process');\nfunction h(req){ exec('ls '+req.query.x); }\n")
	commitAll(t, dir, "bin")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.RuleID == "js.child-process" {
			t.Fatalf("unchanged tracked bin finding must not be new: %#v", res.Findings)
		}
	}
}

func TestUnchangedSymlinkIsNotNew(t *testing.T) {
	dir := initScanRepo(t)
	writeRel(t, dir, "z.js", "const {exec}=require('child_process');\nfunction h(req){ exec('ls '+req.query.x); }\n")
	if err := os.Symlink("z.js", filepath.Join(dir, "a.js")); err != nil {
		t.Skip(err)
	}
	commitAll(t, dir, "link")
	writeRel(t, dir, "README.md", "x\n")
	res, err := Scan(ScanOptions{Root: dir, DiffRef: "HEAD"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.File == "link.js" {
			t.Fatalf("unchanged symlink reported as new: %#v", f)
		}
	}
}

func TestOSVDiffKeyIgnoresVersion(t *testing.T) {
	a := Finding{RuleID: "osv.GHSA-1", Category: CatDependency, File: "package-lock.json", Snippet: "lodash 4.17.4", Title: "lodash@4.17.4 GHSA-1"}
	b := Finding{RuleID: "osv.GHSA-1", Category: CatDependency, File: "package-lock.json", Snippet: "lodash 4.17.15", Title: "lodash@4.17.15 GHSA-1"}
	if DiffKey(a) != DiffKey(b) {
		t.Fatalf("version bump must keep the same diff key: %s vs %s", DiffKey(a), DiffKey(b))
	}
	neu := NewFindings([]Finding{a}, []Finding{b}, nil)
	if len(neu) != 0 {
		t.Fatalf("bump that stays vulnerable must not be new: %#v", neu)
	}
	c := Finding{RuleID: "osv.GHSA-2", Category: CatDependency, File: "package-lock.json", Snippet: "lodash 4.17.15", Title: "lodash@4.17.15 GHSA-2"}
	neu = NewFindings([]Finding{a}, []Finding{b, c}, nil)
	if len(neu) != 1 || neu[0].RuleID != "osv.GHSA-2" {
		t.Fatalf("newly introduced CVE must be new: %#v", neu)
	}
}
