package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aditya-c7/scanbase/internal/demo"
)

func TestDemoCatchesToxicCombos(t *testing.T) {
	dir, err := demo.Materialize()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range res.Findings {
		got[f.RuleID] = true
		if len(f.Evidence) == 0 {
			t.Fatalf("finding missing evidence: %#v", f)
		}
	}
	for _, id := range []string{"js.child-process", "js.eval", "secret.aws-akia", "combo.unauth-injection", "combo.install-unpinned"} {
		if !got[id] {
			t.Errorf("demo missing %s", id)
		}
	}
	if got["combo.weak-jwt-auth"] {
		t.Error("demo must not join a Go JWT finding to a JS login route in another service")
	}
	// A secret that merely sits in a repo with a listening app is not an attack path.
	if got["combo.public-secret"] {
		t.Error("demo must not report combo.public-secret without an exposure path")
	}
}

func TestSelfScanHasNoConfirmed(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skip("module root not found")
	}
	res, err := Scan(ScanOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Tier == "confirmed" {
			t.Errorf("confirmed finding on self-scan: %s %s:%d %v", f.RuleID, f.File, f.Line, f.Evidence)
		}
	}
}
