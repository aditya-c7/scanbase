package engine

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/gitdiff"
)

const (
	maxFileSize     = 5 << 20  // 5 MiB for source files
	maxManifestSize = 32 << 20 // 32 MiB for lockfiles
)

// SkippedFile records a file that was not scanned and why.
type SkippedFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Reason string `json:"reason"`
}

var defaultSkipDirs = map[string]bool{
	".git":             true,
	"vendor":           true,
	"node_modules":     true,
	"dist":             true,
	".idea":            true,
	"__pycache__":      true,
	".venv":            true,
	"venv":             true,
	"testdata":         true,
	".scanbase-backup": true,
	".next":            true,
	"coverage":         true,
	"target":           true,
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
	Workers          int
	OnSkip           func(SkippedFile) // called in path order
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
	tracked := trackedFiles(root)

	var paths []string
	add := func(path string) error {
		paths = append(paths, path)
		return nil
	}

	load := func(path string) (*File, *SkippedFile) {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		if !info.IsDir() {
			rel = filepath.Base(path)
		}
		rel = filepath.ToSlash(rel)
		limit := int64(maxFileSize)
		switch filepath.Base(path) {
		case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "go.sum", "uv.lock", "Pipfile.lock", "Cargo.lock", "Gemfile.lock":
			limit = maxManifestSize
		}
		data, err := ReadFileLimited(path, limit)
		if err != nil {
			skip := &SkippedFile{Path: rel, Reason: "unreadable"}
			if IsTooLarge(err) {
				skip.Reason = fmt.Sprintf("larger than %d MiB", limit>>20)
				if st, serr := os.Stat(path); serr == nil {
					skip.Size = st.Size()
				}
			}
			return nil, skip
		}
		if IsBinary(data) {
			if sourceExt(rel) {
				return nil, &SkippedFile{Path: rel, Reason: "binary"}
			}
			return nil, nil
		}
		return &File{Path: path, Rel: rel, Content: data, Lines: Lines(data)}, nil
	}

	readAll := func() []File {
		loaded := make([]*File, len(paths))
		skipped := make([]*SkippedFile, len(paths))
		parallel(len(paths), opts.Workers, func(i int) { loaded[i], skipped[i] = load(paths[i]) })
		files := make([]File, 0, len(paths))
		for i := range paths {
			if loaded[i] != nil {
				files = append(files, *loaded[i])
			}
			if skipped[i] != nil && opts.OnSkip != nil {
				opts.OnSkip(*skipped[i])
			}
		}
		return files
	}

	if !info.IsDir() {
		if err := add(root); err != nil {
			return nil, err
		}
		return readAll(), nil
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
			if path != root && skipDir(d.Name(), relSlash, gi, opts.RespectGitignore, tracked) {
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
		if !d.Type().IsRegular() && d.Type()&os.ModeSymlink == 0 {
			return nil // never block on pipes or devices
		}
		if d.Type()&os.ModeSymlink != 0 {
			if _, ok := resolveScanSymlink(root, relSlash); !ok {
				return nil
			}
		}
		return add(path)
	})
	if err != nil {
		return nil, err
	}
	return readAll(), nil
}

var generatedDirs = map[string]bool{"bin": true, "build": true, "target": true}

func skipDir(name, rel string, gi gitignore, respect bool, tracked map[string]bool) bool {
	if defaultSkipDirs[name] {
		return true
	}
	if !generatedDirs[name] {
		return false
	}
	if respect && gi.ignored(rel, true) {
		return true
	}
	if tracked == nil {
		// Materialized snapshots and non-git trees have no index. Every file
		// present was written deliberately, so generated directory names stay visible.
		return false
	}
	prefix := rel + "/"
	for p := range tracked {
		if p == rel || strings.HasPrefix(p, prefix) {
			return false
		}
	}
	return true
}

func trackedFiles(root string) map[string]bool {
	listing, err := gitdiff.Git(root, "ls-files", "-z")
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, p := range strings.Split(listing, "\x00") {
		if p != "" {
			out[filepath.ToSlash(p)] = true
		}
	}
	return out
}

func resolveScanSymlink(root, rel string) (string, bool) {
	return gitdiff.ResolveWorktreeSymlink(root, rel)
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
