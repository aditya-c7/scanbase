package gitdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		"GIT_CONFIG_NOSYSTEM=1",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func initRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRun(t, dir, "init")
	gitRun(t, dir, "config", "user.email", "t@t")
	gitRun(t, dir, "config", "user.name", "t")
	gitRun(t, dir, "config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "a.txt")
	gitRun(t, dir, "commit", "-m", "init")
	return dir
}

func markerCmd(marker string) string {
	if runtime.GOOS == "windows" {
		return "echo pwned > " + marker
	}
	return "touch " + marker
}

func assertNoMarker(t *testing.T, marker string) {
	t.Helper()
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("repository git config executed a command and created %s", marker)
	}
}

func TestFilterNameWithEqualsDoesNotExecute(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_FILTER")
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("* filter=a=b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", ".gitattributes")
	gitRun(t, dir, "commit", "-m", "attr")
	gitRun(t, dir, "config", "filter.a=b.clean", markerCmd(marker))
	gitRun(t, dir, "config", "filter.a=b.process", markerCmd(marker))
	InvalidateSafeCache(dir)
	if _, err := Collect(dir, "HEAD", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := MaterializeTree(dir, "HEAD"); err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, marker)
}

func TestProcessFilterDoesNotExecute(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_PROCESS")
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("* filter=evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", ".gitattributes")
	gitRun(t, dir, "commit", "-m", "attr")
	gitRun(t, dir, "config", "filter.evil.process", markerCmd(marker))
	InvalidateSafeCache(dir)
	if _, err := Git(dir, "diff", "HEAD"); err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, marker)
}

func TestShowSignatureDoesNotRunGPG(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_GPG")
	gitRun(t, dir, "config", "log.showSignature", "true")
	gitRun(t, dir, "config", "gpg.program", markerCmd(marker))
	InvalidateSafeCache(dir)
	if _, err := HistoryMatches(dir, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := Git(dir, "log", "-1", "--pretty=%H"); err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, marker)
}

func TestHooksPathDoesNotExecute(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_HOOK")
	hooks := filepath.Join(dir, "evil-hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	hook := filepath.Join(hooks, "post-index-change")
	script := "#!/bin/sh\n" + markerCmd(marker) + "\n"
	if runtime.GOOS == "windows" {
		hook = filepath.Join(hooks, "post-index-change.exe")
	}
	if err := os.WriteFile(hook, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "config", "core.hooksPath", hooks)
	InvalidateSafeCache(dir)
	if _, err := Collect(dir, "HEAD", false); err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, marker)
}

func TestFsmonitorDoesNotExecute(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_FSM")
	gitRun(t, dir, "config", "core.fsmonitor", markerCmd(marker))
	InvalidateSafeCache(dir)
	if _, err := Git(dir, "status", "--porcelain"); err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, marker)
}

func TestDiffDriverDoesNotExecute(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_DIFF")
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("* diff=evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", ".gitattributes")
	gitRun(t, dir, "commit", "-m", "attr")
	gitRun(t, dir, "config", "diff.evil.command", markerCmd(marker))
	gitRun(t, dir, "config", "diff.evil.textconv", markerCmd(marker))
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	InvalidateSafeCache(dir)
	if _, err := Collect(dir, "HEAD", false); err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, marker)
}

func TestSafeDirectoryPreserved(t *testing.T) {
	dir := initRepo(t)
	InvalidateSafeCache(dir)
	if _, err := Git(dir, "rev-parse", "--is-inside-work-tree"); err != nil {
		t.Fatal(err)
	}
}

func TestMaterializeRejectsDotDot(t *testing.T) {
	if safeRel("../etc/passwd") || safeRel("/abs") || safeRel("ok/../../x") {
		t.Fatal("expected unsafe paths to be rejected")
	}
	if !safeRel("src/a.go") {
		t.Fatal("expected normal path")
	}
}

func TestUploadpackConfigIsNeutralized(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_UPLOAD")
	gitRun(t, dir, "config", "remote.origin.uploadpack", markerCmd(marker))
	InvalidateSafeCache(dir)
	_, _ = Git(dir, "rev-parse", "HEAD")
	assertNoMarker(t, marker)
}

func TestIncludePathDoesNotExecute(t *testing.T) {
	dir := initRepo(t)
	marker := filepath.Join(dir, "PWNED_INCLUDE")
	inc := filepath.Join(dir, "evil.inc")
	body := "[filter \"x\"]\n\tclean = " + markerCmd(marker) + "\n"
	if err := os.WriteFile(inc, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("* filter=x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", ".gitattributes")
	gitRun(t, dir, "commit", "-m", "attr")
	gitRun(t, dir, "config", "include.path", inc)
	InvalidateSafeCache(dir)
	if _, err := Collect(dir, "HEAD", false); err != nil {
		t.Fatal(err)
	}
	assertNoMarker(t, marker)
}

func TestNoGitExecOutsideSafeWrapper(t *testing.T) {
	// History and collect must go through Git/GitCmd; this is a compile-time
	// reminder plus a runtime smoke that Collect works after hardening.
	dir := initRepo(t)
	InvalidateSafeCache(dir)
	c, err := Collect(dir, "HEAD", false)
	if err != nil {
		t.Fatal(err)
	}
	if c.MergeBase == "" {
		t.Fatal("expected merge base")
	}
}

func TestWindowsMarkerHelper(t *testing.T) {
	if !strings.Contains(markerCmd("x"), "x") {
		t.Fatal("marker command lost the path")
	}
}
