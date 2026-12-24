package gitdiff

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestHistoryLinesAndStatus(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t.test", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gone := "AKIA" + "QWERTYUIOPASDFGH"
	kept := "AKIA" + "ZXCVBNMLKJHGFDSA"
	git("init", "-q")
	write("cfg.env", "a=1\nb=2\n")
	git("add", "-A")
	git("commit", "-qm", "base")
	write("cfg.env", "a=1\nb=2\nc=3\nold="+gone+"\nnew="+kept+"\n")
	git("add", "-A")
	git("commit", "-qm", "add")
	write("cfg.env", "a=1\nb=2\nc=3\nnew="+kept+"\n")
	git("add", "-A")
	git("commit", "-qm", "remove")

	ms, err := HistoryMatches(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("%#v", ms)
	}
	for _, m := range ms {
		f := m.Finding
		switch m.Value {
		case gone:
			if f.Line != 4 || f.SecretStatus != "historical" {
				t.Errorf("gone: line %d %s", f.Line, f.SecretStatus)
			}
		case kept:
			if f.Line != 5 || f.SecretStatus != "active" {
				t.Errorf("kept: line %d %s", f.Line, f.SecretStatus)
			}
		}
	}
}
