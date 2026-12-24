package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDependencyScanIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"dependencies":{"a":"1","b":"1","c":"1"}}`)
	write("package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1","b":"1","c":"1"}},"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0"},"node_modules/c":{"version":"1.0.0"}}}`)
	write("bun.lock", `{"packages":{"a":["a@1.0.1","",{},""],"b":["b@1.0.1","",{},""],"c":["c@1.0.1","",{},""]}}`)
	var first string
	for i := 0; i < 10; i++ {
		res, err := Scan(ScanOptions{Root: dir})
		if err != nil {
			t.Fatal(err)
		}
		got, drift := "", 0
		for _, f := range res.Findings {
			got += f.Fingerprint + f.Title + f.Snippet + ";"
			if f.RuleID == "supply.lockfile-drift" {
				drift++
			}
		}
		if drift != 1 {
			t.Fatalf("want one grouped drift finding, got %d", drift)
		}
		if i == 0 {
			first = got
		} else if got != first {
			t.Fatalf("run %d differs: %s != %s", i, got, first)
		}
	}
}
