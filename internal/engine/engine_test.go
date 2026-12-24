package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBaselineRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "base.json")
	fs := []Finding{{RuleID: "r", File: "a.go", Line: 1, Snippet: "bad()", Severity: SeverityHigh}}
	if err := SaveBaseline(path, fs); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	left := FilterBaseline(fs, b)
	if len(left) != 0 {
		t.Fatalf("expected baseline to swallow finding, left=%#v", left)
	}
	fresh := []Finding{{RuleID: "r", File: "a.go", Line: 9, Snippet: "other()", Severity: SeverityHigh}}
	left = FilterBaseline(fresh, b)
	if len(left) != 1 {
		t.Fatalf("new finding should remain: %#v", left)
	}
}

func TestConfigCustomRule(t *testing.T) {
	dir := t.TempDir()
	cfg := "custom_rules:\n  - id: custom.todo\n    pattern: DANGERZONE\n    severity: high\n    message: nope\n"
	if err := os.WriteFile(filepath.Join(dir, ".faultline.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello DANGERZONE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.RuleID == "custom.todo" {
			found = true
		}
	}
	if !found {
		t.Fatalf("custom rule missing: %#v", res.Findings)
	}
}

func TestFingerprintStable(t *testing.T) {
	a := Finding{RuleID: "r", File: "a.go", Snippet: "  foo()  "}
	b := Finding{RuleID: "r", File: "a.go", Snippet: "foo()"}
	if StableFingerprint(a) != StableFingerprint(b) {
		t.Fatal("fingerprint should ignore surrounding space")
	}
}
