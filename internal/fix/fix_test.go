package fix

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

var sample = map[string]string{
	"main.go": `package main

import (
	"crypto/tls"
	"net/http"
	"time"
)

var cfg = &tls.Config{InsecureSkipVerify: true}

var srv = &http.Server{Addr: ":8080"}

var d = time.Second

func set(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:  "sid",
		Value: "x",
	})
}
`,
	"Dockerfile":                "FROM alpine:3.20\nRUN true\nCMD [\"/app\"]\n",
	".github/workflows/ci.yml":  "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test ./...\n",
	".github/workflows/rel.yml": "name: rel\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh release create v1\n",
	"web/index.html": `<a href="x" target="_blank">x</a>
<a href="y" rel="nofollow" target="_blank">y</a>
<!-- <a target="_blank">c</a> -->
`,
	"web/a.jsx": `const a = <a onClick={() => go()} target="_blank" rel="noopener">x</a>;
`,
}

func setup(t *testing.T) (string, []finding.Finding, Options) {
	t.Helper()
	dir := t.TempDir()
	var files []string
	for name, body := range sample {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
		files = append(files, name)
	}
	fs := []finding.Finding{
		{RuleID: "go.tls-skip-verify", File: "main.go", Line: 9},
		{RuleID: "go.http-no-timeout", File: "main.go", Line: 11},
		{RuleID: "go.insecure-cookie", File: "main.go", Line: 16},
		{RuleID: "docker.missing-user", File: "Dockerfile", Line: 1},
		{RuleID: "go.sqli", File: "main.go", Line: 1},
	}
	return dir, fs, Options{Files: files}
}

func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for name := range sample {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		m[name] = string(b)
	}
	return m
}

func TestDryRunThenApplyIsIdempotent(t *testing.T) {
	dir, fs, opts := setup(t)
	plan, err := Build(dir, fs, opts)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range snapshot(t, dir) {
		if body != sample[name] {
			t.Fatalf("dry run changed %s", name)
		}
	}
	out := plan.Render(0)
	for _, want := range []string{"+++ b/main.go", "-var cfg = &tls.Config{InsecureSkipVerify: true}", "InsecureSkipVerify: false", "+USER 65532:65532", "+permissions: read-all", "[unsafe, not included] gha.permissions-missing", "need a manual fix", "go.sqli"} {
		if !strings.Contains(out, want) {
			t.Fatalf("plan missing %q\n%s", want, out)
		}
	}
	applied, skipped, err := plan.Apply(dir, true)
	if err != nil || len(skipped) != 0 || len(applied) != 4 {
		t.Fatalf("applied=%v skipped=%v err=%v", applied, skipped, err)
	}
	got := snapshot(t, dir)
	for _, want := range []string{"ReadHeaderTimeout: 5 * time.Second", "HttpOnly: true", "Secure:   true", "SameSite: http.SameSiteLaxMode"} {
		if !strings.Contains(got["main.go"], want) {
			t.Fatalf("main.go missing %q\n%s", want, got["main.go"])
		}
	}
	if strings.Count(got["web/index.html"], "noopener noreferrer") != 2 || got["web/a.jsx"] != sample["web/a.jsx"] {
		t.Fatalf("rel fix wrong\n%s", got["web/index.html"])
	}
	if got[".github/workflows/rel.yml"] != sample[".github/workflows/rel.yml"] {
		t.Fatal("unsafe fix applied without --unsafe")
	}
	if st, _ := os.Stat(filepath.Join(dir, "main.go")); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode())
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".scanbase-backup", "*", "main.go")); len(m) != 1 {
		t.Fatalf("backup %v", m)
	}
	again, err := Build(dir, fs, opts)
	if err != nil || again.Patches() != 0 {
		t.Fatalf("second run patches=%d err=%v\n%s", again.Patches(), err, again.Render(0))
	}
}

func TestStaleInvalidAndOverlapAreSkipped(t *testing.T) {
	dir, fs, opts := setup(t)
	plan, err := Build(dir, fs, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	_, skipped, err := plan.Apply(dir, false)
	if err != nil || len(skipped) != 1 {
		t.Fatalf("skipped=%v err=%v", skipped, err)
	}
	data := []byte("abcdef")
	out, kept, why := apply(data, []Patch{
		{Edits: []Edit{{Start: 1, End: 3, Old: "bc", New: "X"}}},
		{Edits: []Edit{{Start: 2, End: 4, Old: "cd", New: "Y"}}},
		{Edits: []Edit{{Start: 4, End: 5, Old: "zz", New: "Y"}}},
	})
	if !bytes.Equal(out, []byte("aXdef")) || len(kept) != 1 || len(why) != 2 {
		t.Fatalf("out=%s kept=%d why=%v", out, len(kept), why)
	}
}

func TestSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(outside, []byte("FROM a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "Dockerfile")); err != nil {
		t.Skip(err)
	}
	plan, err := Build(dir, []finding.Finding{{RuleID: "docker.missing-user", File: "Dockerfile", Line: 1}}, Options{})
	if err != nil || plan.Patches() != 0 {
		t.Fatalf("patches=%d err=%v", plan.Patches(), err)
	}
}
