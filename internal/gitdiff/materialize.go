package gitdiff

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// MaterializeTree writes commit (or the index when commit is empty and staged)
// into a temporary directory using cat-file, never checkout or archive, so
// smudge filters cannot run. The returned dir matches the scan root.
func MaterializeTree(root, commit string) (string, func(), error) {
	top, err := Git(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", nil, fmt.Errorf("%w: %s is not a git repository", ErrDiff, root)
	}
	top = strings.TrimSpace(top)
	prefix := Prefix(root)
	tmp, err := os.MkdirTemp("", "scanbase-tree-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmp) }

	var listing []byte
	if commit == "" {
		listing, err = GitBytes(top, "ls-files", "-s", "-z")
	} else {
		listing, err = GitBytes(top, "ls-tree", "-r", "-z", "--full-tree", commit)
	}
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("%w: %v", ErrDiff, err)
	}
	if err := writeTree(top, tmp, listing, commit == ""); err != nil {
		cleanup()
		return "", nil, err
	}
	sub := tmp
	if prefix != "" {
		sub = filepath.Join(tmp, filepath.FromSlash(prefix))
		if err := os.MkdirAll(sub, 0o700); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	return sub, cleanup, nil
}

// MaterializeIndex writes the staged tree without running checkout filters.
func MaterializeIndex(dir string) (string, func(), error) {
	return MaterializeTree(dir, "")
}

type treeEnt struct {
	mode, sha, rel string
	symlink        bool
}

func writeTree(repo, dest string, listing []byte, index bool) error {
	var ents []treeEnt
	for _, rec := range bytes.Split(listing, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		e, ok := parseTreeEnt(string(rec), index)
		if !ok {
			continue
		}
		if !safeRel(e.rel) {
			return fmt.Errorf("%w: refusing path %q", ErrDiff, e.rel)
		}
		ents = append(ents, e)
	}
	byRel := map[string]treeEnt{}
	for _, e := range ents {
		byRel[e.rel] = e
	}
	// Regular files first so a symlink can resolve a target that sorts later.
	for _, e := range ents {
		if e.symlink || e.mode == "120000" {
			continue
		}
		target := filepath.Join(dest, filepath.FromSlash(e.rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if e.mode == "160000" { // gitlink / submodule
			_ = os.MkdirAll(target, 0o700)
			continue
		}
		body, err := GitBytes(repo, "cat-file", "blob", e.sha)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrDiff, err)
		}
		if err := os.WriteFile(target, body, 0o644); err != nil {
			return err
		}
	}
	for _, e := range ents {
		if !e.symlink && e.mode != "120000" {
			continue
		}
		body, err := GitBytes(repo, "cat-file", "blob", e.sha)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrDiff, err)
		}
		if err := writeResolvedSymlink(repo, dest, e.rel, string(body), byRel); err != nil {
			return err
		}
	}
	return nil
}

func parseTreeEnt(rec string, index bool) (treeEnt, bool) {
	if index {
		// mode SP sha SP stage TAB path
		tab := strings.IndexByte(rec, '\t')
		if tab < 0 {
			return treeEnt{}, false
		}
		fields := strings.Fields(rec[:tab])
		if len(fields) < 3 {
			return treeEnt{}, false
		}
		return treeEnt{mode: fields[0], sha: fields[1], rel: filepath.ToSlash(rec[tab+1:]), symlink: fields[0] == "120000"}, true
	}
	// mode SP type SP sha TAB path
	tab := strings.IndexByte(rec, '\t')
	if tab < 0 {
		return treeEnt{}, false
	}
	fields := strings.Fields(rec[:tab])
	if len(fields) < 3 || fields[1] != "blob" && fields[0] != "160000" {
		if len(fields) >= 3 && fields[0] == "160000" {
			return treeEnt{mode: fields[0], sha: fields[2], rel: filepath.ToSlash(rec[tab+1:])}, true
		}
		return treeEnt{}, false
	}
	return treeEnt{mode: fields[0], sha: fields[2], rel: filepath.ToSlash(rec[tab+1:]), symlink: fields[0] == "120000"}, true
}

func safeRel(rel string) bool {
	rel = filepath.ToSlash(rel)
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\x00") {
		return false
	}
	clean := path.Clean(rel)
	return clean != ".." && !strings.HasPrefix(clean, "../")
}

// writeResolvedSymlink applies one rule on both sides of a differential scan:
// in-repo regular targets are copied as file content; anything else is skipped.
func writeResolvedSymlink(repo, dest, rel, target string, ents map[string]treeEnt) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	joined := path.Clean(path.Join(path.Dir(rel), filepath.ToSlash(target)))
	if path.IsAbs(target) || !safeRel(joined) {
		return nil
	}
	e, ok := ents[joined]
	if !ok || e.mode == "120000" || e.mode == "160000" {
		return nil
	}
	body, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(joined)))
	if err != nil {
		body, err = GitBytes(repo, "cat-file", "blob", e.sha)
		if err != nil {
			return nil
		}
	}
	out := filepath.Join(dest, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return err
	}
	return os.WriteFile(out, body, 0o644)
}

// ResolveWorktreeSymlink copies an in-repo regular target over a symlink path
// so the working tree uses the same rule as a materialized base.
func ResolveWorktreeSymlink(root, rel string) (string, bool) {
	abs := filepath.Join(root, filepath.FromSlash(rel))
	fi, err := os.Lstat(abs)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return "", false
	}
	target, err := os.Readlink(abs)
	if err != nil {
		return "", false
	}
	joined := target
	if !filepath.IsAbs(target) {
		joined = filepath.Join(filepath.Dir(abs), target)
	}
	resolved, err := filepath.Abs(joined)
	if err != nil {
		return "", false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	relToRoot, err := filepath.Rel(rootAbs, resolved)
	if err != nil || strings.HasPrefix(relToRoot, "..") {
		return "", false
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	return resolved, true
}
