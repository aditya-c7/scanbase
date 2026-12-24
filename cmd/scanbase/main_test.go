package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aditya-c7/scanbase/internal/demo"
)

func cli(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	stdout, stderr = &out, &errb
	defer func() { stdout, stderr = io.Writer(os.Stdout), io.Writer(os.Stderr) }()
	code := run(args)
	return code, out.String(), errb.String()
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const bad = "package app\n\nimport \"crypto/tls\"\n\nvar A = &tls.Config{InsecureSkipVerify: true}\n"

func TestExitCodesAndFlags(t *testing.T) {
	dir, err := demo.Materialize()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if code, out, _ := cli(t, "scan", dir); code != exitOK || strings.Contains(out, "\x1b[") {
		t.Fatalf("plain scan code=%d", code)
	}
	for _, c := range []struct {
		code int
		args []string
	}{
		{exitPolicy, []string{"scan", dir, "--fail-on", "high"}},
		{exitPolicy, []string{"scan", dir, "--max-findings", "1"}},
		{exitUsage, []string{"scan", dir, "--nope"}},
		{exitUsage, []string{"scan", dir, "--format", "xml"}},
		{exitUsage, []string{"scan", dir, "--staged", "--diff", "main"}},
		{exitScan, []string{"scan", filepath.Join(dir, "missing")}},
		{exitScan, []string{"scan", dir, "--diff", "main"}},
		{exitUsage, []string{"explain", "nonsense"}},
		{exitOK, []string{"explain", "go.sqli"}},
		{exitOK, []string{"help"}},
	} {
		if code, _, errs := cli(t, c.args...); code != c.code {
			t.Errorf("%v: code=%d want %d %s", c.args, code, c.code, errs)
		}
	}
	if _, out, _ := cli(t, "scan", "--color", "always", dir); !strings.Contains(out, "\x1b[") {
		t.Error("--color always ignored")
	}
	report := filepath.Join(t.TempDir(), "r.sarif")
	code, out, errs := cli(t, "scan", dir, "--format", "sarif", "-o", report)
	data, err := os.ReadFile(report)
	if code != exitOK || out != "" || err != nil || !bytes.Contains(data, []byte("primaryLocationLineHash")) || !strings.Contains(errs, "wrote") {
		t.Fatalf("output: code=%d err=%v %s", code, err, errs)
	}
	_, fixOut, _ := cli(t, "fix", dir)
	if !strings.Contains(fixOut, "+++ b/") || strings.Contains(fixOut, "+# ") {
		t.Fatalf("demo fix:\n%s", fixOut)
	}
	if code, _, _ := cli(t, "fix", dir, "--check"); code != exitPolicy {
		t.Fatalf("--check code=%d", code)
	}
}

func TestStrictConfig(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.go"), bad)
	write(t, filepath.Join(dir, ".scanbase.yaml"), "version: 1\nfail_onn: high\n")
	if code, _, errs := cli(t, "scan", dir); code != exitUsage || !strings.Contains(errs, "fail_onn") {
		t.Fatalf("code=%d %s", code, errs)
	}
	write(t, filepath.Join(dir, ".scanbase.yaml"), "version: 1\nfail_on: low\n")
	if code, _, _ := cli(t, "scan", dir); code != exitPolicy {
		t.Fatalf("config fail_on code=%d", code)
	}
}

func TestLargeFileWarns(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "big.js"), strings.Repeat("// x\n", 1<<20+10))
	write(t, filepath.Join(dir, "mid.go"), "package a\n"+strings.Repeat("// x\n", 300000))
	_, out, _ := cli(t, "scan", dir, "--format", "json")
	if !strings.Contains(out, "not scanned: big.js (larger than 5 MiB)") || strings.Contains(out, "not scanned: mid.go") {
		t.Fatal(out[:min(len(out), 1500)])
	}
	if code, _, errs := cli(t, "scan", dir, "--fail-on", "high"); code != exitScan {
		t.Fatalf("oversize gated scan must exit 3, got %d %s", code, errs)
	}
	if code, _, _ := cli(t, "scan", dir, "--fail-on", "high", "--allow-incomplete"); code != exitOK {
		t.Fatalf("--allow-incomplete should pass, got %d", code)
	}
}

func TestBaselineCreateCompare(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.go"), bad)
	if code, out, errs := cli(t, "baseline", "create", dir); code != exitOK {
		t.Fatal(out, errs)
	}
	write(t, filepath.Join(dir, "b.go"), strings.Replace(bad, "var A", "var B", 1))
	code, out, _ := cli(t, "baseline", "compare", dir, "--fail-on", "low")
	if code != exitPolicy || !strings.Contains(out, "new 1  existing 1  fixed 0") {
		t.Fatalf("code=%d %s", code, out)
	}
}

func TestInit(t *testing.T) {
	dir := t.TempDir()
	if code, _, errs := cli(t, "init", dir); code != exitOK {
		t.Fatal(errs)
	}
	wf, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "scanbase.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(wf, &doc); err != nil || doc["permissions"] == nil {
		t.Fatalf("workflow: %v", err)
	}
	uses := regexp.MustCompile(`uses: (\S+)`).FindAllStringSubmatch(string(wf), -1)
	if len(uses) != 3 {
		t.Fatalf("uses=%v", uses)
	}
	for _, u := range uses {
		if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(u[1]) {
			t.Fatalf("not pinned: %s", u[1])
		}
	}
	if code, _, errs := cli(t, "scan", dir); code != exitOK {
		t.Fatalf("generated config rejected: %s", errs)
	}
	if code, _, _ := cli(t, "init", dir); code != exitUsage {
		t.Fatal("overwrote without --force")
	}
	if code, _, _ := cli(t, "init", dir, "--force", "--with-baseline"); code != exitOK {
		t.Fatal("force failed")
	}
	if code, _, errs := cli(t, "scan", dir); code != exitOK {
		t.Fatal(errs)
	}
}

type repo struct {
	t   *testing.T
	dir string
}

func (r repo) git(args ...string) {
	r.t.Helper()
	full := append([]string{"-C", r.dir, "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)
	if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
		r.t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func (r repo) commit(msg string) { r.git("add", "-A"); r.git("commit", "-qm", msg) }

func variant(name string) string { return strings.Replace(bad, "var A", "var "+name, 1) }

func scanned(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errs := cli(t, append([]string{"scan", "--format", "json"}, args...)...)
	if code != exitOK {
		t.Fatalf("%v: %d %s", args, code, errs)
	}
	files := regexp.MustCompile(`(?m)^      "file": "([^"]+)"`).FindAllStringSubmatch(out, -1)
	var names []string
	for _, f := range files {
		names = append(names, f[1])
	}
	return strings.Join(names, ",")
}

func TestDiffAndStaged(t *testing.T) {
	r := repo{t, t.TempDir()}
	r.git("init", "-q", "-b", "main")
	write(t, filepath.Join(r.dir, "svc", "old.go"), variant("Old"))
	write(t, filepath.Join(r.dir, "moved.go"), variant("Moved"))
	r.commit("base")
	r.git("checkout", "-qb", "feature")
	write(t, filepath.Join(r.dir, "svc", "feat.go"), variant("Feat"))
	r.git("mv", "moved.go", "renamed.go")
	r.commit("feature")
	r.git("checkout", "-q", "main")
	write(t, filepath.Join(r.dir, "onmain.go"), variant("OnMain"))
	r.commit("main moved on")
	r.git("checkout", "-q", "feature")
	write(t, filepath.Join(r.dir, "svc", "untracked.go"), variant("Untracked"))

	got := scanned(t, r.dir, "--diff", "main")
	for _, want := range []string{"svc/feat.go", "svc/untracked.go"} {
		if !strings.Contains(got, want) {
			t.Fatalf("diff missing %s: %s", want, got)
		}
	}
	if strings.Contains(got, "old.go") || strings.Contains(got, "renamed.go") || strings.Contains(got, "onmain") {
		t.Fatalf("diff reported existing: %s", got)
	}
	_, out, _ := cli(t, "scan", r.dir, "--diff", "main")
	if !strings.Contains(out, "merge-base") || !strings.Contains(out, "existing hidden 2") {
		t.Fatalf("summary: %s", out)
	}
	if got := scanned(t, filepath.Join(r.dir, "svc"), "--diff", "main"); got != "feat.go,untracked.go" && got != "untracked.go,feat.go" {
		t.Fatalf("subdirectory: %q", got)
	}

	write(t, filepath.Join(r.dir, "staged.go"), variant("Staged"))
	r.git("add", "staged.go")
	write(t, filepath.Join(r.dir, "staged.go"), "package app\n") // unstaged revert
	write(t, filepath.Join(r.dir, "svc", "old.go"), variant("Old")+variant("X")[len("package app\n\nimport \"crypto/tls\"\n"):])
	if got := scanned(t, r.dir, "--staged"); got != "staged.go" {
		t.Fatalf("staged: %q", got)
	}
	if code, _, _ := cli(t, "scan", r.dir, "--diff", "nope"); code != exitScan {
		t.Fatal("unknown ref should exit 3")
	}
}

func TestColorFlagOnDemoAndFix(t *testing.T) {
	for _, cmd := range []string{"demo", "fix"} {
		if code, _, _ := cli(t, cmd, "--color", "bogus"); code != exitUsage {
			t.Fatalf("%s accepted a bad --color: %d", cmd, code)
		}
	}
	if _, out, _ := cli(t, "demo", "--color", "always"); !strings.Contains(out, "\x1b[") {
		t.Fatal("demo not colored")
	}
	if _, out, _ := cli(t, "demo", "--color", "never"); strings.Contains(out, "\x1b[") {
		t.Fatal("demo colored")
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "main.go"), "package main\n\nimport \"crypto/tls\"\n\nvar A = &tls.Config{InsecureSkipVerify: true}\n")
	if _, out, _ := cli(t, "fix", "--color", "always", dir); !strings.Contains(out, "\x1b[38;5;71m+var A") || !strings.Contains(out, "\x1b[38;5;203m-var A") {
		t.Fatalf("diff not colored: %q", out)
	}
}
