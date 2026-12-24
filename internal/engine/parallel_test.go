package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestParallelScanDeterministicAndRaceFree(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 40; i++ {
		sub := filepath.Join(dir, fmt.Sprintf("p%d", i%8))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{
			fmt.Sprintf("a%d.go", i): fmt.Sprintf("package p\n\nimport \"crypto/tls\"\n\nvar C%d = &tls.Config{InsecureSkipVerify: true}\n", i),
			fmt.Sprintf("b%d.js", i): "eval(req.query.x)\n",
			fmt.Sprintf("c%d.py", i): "import os\neval(input())\n",
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(sub, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	scan := func(workers int) string {
		live := &Progress{}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { // a UI reading progress while workers write it
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = live.Files.Load(), live.Engine()
				}
			}
		}()
		res, err := Scan(ScanOptions{Root: dir, Workers: workers, Live: live, GitHistoryDepth: -1})
		close(stop)
		wg.Wait()
		if err != nil {
			t.Fatal(err)
		}
		if live.Files.Load() != 120 || len(res.Findings) == 0 {
			t.Fatalf("files=%d findings=%d", live.Files.Load(), len(res.Findings))
		}
		data, _ := json.Marshal(res.Findings)
		return string(data)
	}
	want := scan(1)
	for i := 0; i < 5; i++ {
		if scan(8) != want {
			t.Fatal("parallel scan differs from serial scan")
		}
	}
}
