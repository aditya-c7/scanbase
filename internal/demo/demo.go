package demo

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed sample/**
var sampleFS embed.FS

// Extract writes the bundled sample repo to dest.
func Extract(dest string) error {
	return fs.WalkDir(sampleFS, "sample", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel("sample", path)
		if err != nil {
			return err
		}
		target := filepath.Join(dest, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := sampleFS.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

// Materialize extracts the sample into a temp directory and returns its path.
func Materialize() (string, error) {
	dir, err := os.MkdirTemp("", "faultline-demo-*")
	if err != nil {
		return "", err
	}
	if err := Extract(dir); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// Banner is printed before a demo scan.
func Banner(dir string) string {
	return fmt.Sprintf("faultline demo  scanning bundled vulnerable sample at %s", dir)
}
