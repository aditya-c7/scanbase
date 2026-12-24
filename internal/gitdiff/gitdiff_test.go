package gitdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/aditya-c7/faultline/internal/finding"
)

func TestParseUnified(t *testing.T) {
	diff := `diff --git a/a.go b/a.go
--- a/a.go
+++ b/a.go
@@ -1,0 +2,2 @@
+foo
+bar
`
	ch := ParseUnified(diff)
	if !ch["a.go"][2] || !ch["a.go"][3] {
		t.Fatalf("%#v", ch)
	}
}

func TestDiffFilterTempRepo(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	run("git", "init")
	run("git", "config", "user.email", "t@t")
	run("git", "config", "user.name", "t")
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\nfunc A() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("git", "add", "a.go")
	run("git", "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\nfunc A() {}\nfunc B() { eval() }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := Diff(dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	fs := []finding.Finding{
		{File: "a.go", Line: 1, RuleID: "old"},
		{File: "a.go", Line: 3, RuleID: "new"},
	}
	got := Filter(fs, changed, dir)
	if len(got) != 1 || got[0].RuleID != "new" {
		t.Fatalf("filtered=%#v changed=%#v", got, changed)
	}
}
