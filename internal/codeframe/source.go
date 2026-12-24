package codeframe

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Source provides the lines of a file named by a finding.
type Source interface {
	Lines(file string) []string
}

// Files is a concurrency-safe Source backed by preloaded lines, falling back to
// files under Root.
type Files struct {
	Root   string
	mu     sync.Mutex
	cache  map[string][]string
	hidden map[string]map[int]bool
}

// NewFiles builds a Source. Lines holding a secret finding are never printed.
func NewFiles(root string, preloaded map[string][]string, fs []finding.Finding) *Files {
	s := &Files{Root: root, cache: map[string][]string{}, hidden: map[string]map[int]bool{}}
	for k, v := range preloaded {
		s.cache[k] = v
	}
	for _, f := range fs {
		if !IsSecret(f) || f.Line < 1 || strings.HasPrefix(f.RuleID, "secret.history.") {
			continue
		}
		if s.hidden[f.File] == nil {
			s.hidden[f.File] = map[int]bool{}
		}
		s.hidden[f.File][f.Line] = true
	}
	return s
}

// Lines returns the file's lines or nil when unavailable.
func (s *Files) Lines(file string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l, ok := s.cache[file]; ok {
		return l
	}
	var out []string
	if p, ok := s.path(file); ok {
		if data, err := finding.ReadFileLimited(p, 32<<20); err == nil && !finding.IsBinary(data) {
			out = finding.Lines(data)
		}
	}
	s.cache[file] = out
	return out
}

// Hidden reports whether a line must not be shown because it holds a secret.
func (s *Files) Hidden(file string, line int) bool { return s.hidden[file][line] }

func (s *Files) path(file string) (string, bool) {
	if s.Root == "" || file == "" || filepath.IsAbs(file) {
		return "", false
	}
	root := s.Root
	if st, err := os.Stat(root); err == nil && !st.IsDir() {
		root = filepath.Dir(root)
	}
	p := filepath.Join(root, filepath.FromSlash(file))
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return p, true
}
