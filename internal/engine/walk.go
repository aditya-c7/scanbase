package engine

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

const maxFileSize = 1 << 20 // 1 MiB

var defaultSkipDirs = map[string]bool{
	".git":         true,
	"vendor":       true,
	"node_modules": true,
	"dist":         true,
	"build":        true,
	"bin":          true,
	".idea":        true,
	".vscode":      true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
	"testdata":     true,
	".next":        true,
	"coverage":     true,
	"target":       true,
}

// File is a scanned source file.
type File struct {
	Path    string
	Rel     string
	Content []byte
	Lines   []string
}

// WalkOptions controls file discovery.
type WalkOptions struct {
	Root             string
	SkipDemo         bool
	RespectGitignore bool
}

type gitignore struct {
	patterns []string
}

func loadGitignore(root string) gitignore {
	var g gitignore
	f, err := os.Open(filepath.Join(root, ".gitignore"))
	if err != nil {
		return g
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		g.patterns = append(g.patterns, line)
	}
	return g
}

func (g gitignore) ignored(rel string, isDir bool) bool {
	rel = filepath.ToSlash(rel)
	base := filepath.Base(rel)
	for _, p := range g.patterns {
		neg := false
		if strings.HasPrefix(p, "!") {
			neg = true
			p = p[1:]
		}
		dirOnly := strings.HasSuffix(p, "/")
		p = strings.TrimSuffix(p, "/")
		p = strings.TrimPrefix(p, "/")
		if dirOnly && !isDir {
			continue
		}
		matched := false
		if strings.Contains(p, "/") {
			matched = globMatch(p, rel)
		} else {
			matched = globMatch(p, base) || globMatch(p, rel)
		}
		if matched {
			if neg {
				return false
			}
			return true
		}
	}
	return false
}

func globMatch(pattern, name string) bool {
	ok, err := filepath.Match(pattern, name)
	if err == nil && ok {
		return true
	}
	// ** support (simple)
	if strings.Contains(pattern, "**") {
		p := strings.ReplaceAll(pattern, "**", "*")
		ok, err = filepath.Match(p, name)
		return err == nil && ok
	}
	return false
}

// Walk discovers scannable files under root.
func Walk(opts WalkOptions) ([]File, error) {
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	var gi gitignore
	if opts.RespectGitignore {
		gi = loadGitignore(root)
		if !info.IsDir() {
			gi = loadGitignore(filepath.Dir(root))
		}
	}

	var files []File
	add := func(path string) error {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		if !info.IsDir() {
			rel = filepath.Base(path)
		}
		limit := int64(maxFileSize)
		switch filepath.Base(path) {
		case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "go.sum":
			limit = 16 << 20
		}
		data, err := ReadFileLimited(path, limit)
		if err != nil {
			if IsTooLarge(err) {
				return nil
			}
			return nil // skip unreadable
		}
		if IsBinary(data) {
			return nil
		}
		files = append(files, File{
			Path:    path,
			Rel:     filepath.ToSlash(rel),
			Content: data,
			Lines:   Lines(data),
		})
		return nil
	}

	if !info.IsDir() {
		if err := add(root); err != nil {
			return nil, err
		}
		return files, nil
	}

	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if path != root && defaultSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			if opts.SkipDemo && (relSlash == "internal/demo" || strings.HasPrefix(relSlash, "internal/demo/")) {
				return filepath.SkipDir
			}
			if opts.RespectGitignore && path != root && gi.ignored(relSlash, true) {
				return filepath.SkipDir
			}
			return nil
		}
		if opts.RespectGitignore && gi.ignored(relSlash, false) {
			return nil
		}
		return add(path)
	})
	return files, err
}

// ShouldScanDemo reports whether root itself is the demo tree.
func ShouldScanDemo(root string) bool {
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	slash := filepath.ToSlash(abs)
	return strings.Contains(slash, "/internal/demo") || strings.HasSuffix(slash, "internal/demo")
}
