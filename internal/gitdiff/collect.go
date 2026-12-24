package gitdiff

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AllLines marks a file whose every line is new (untracked).
const AllLines = -1

// ErrDiff wraps failures to compute a diff (not a repository, unknown ref).
var ErrDiff = errors.New("diff mode unavailable")

// Changes is the set of changed lines, keyed by scan-root relative path.
type Changes struct {
	Lines     ChangedLines
	Ref       string
	MergeBase string
	Staged    bool
	Warnings  []string
}

// Git runs git in dir with repository-configured hooks for helpers disabled.
func Git(dir string, args ...string) (string, error) {
	full := append([]string{"-C", dir, "-c", "core.quotepath=false", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false"}, args...)
	cmd := exec.Command("git", full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func resolve(dir, ref string) (string, error) {
	out, err := Git(dir, "rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("unknown git ref %q", ref)
	}
	return strings.TrimSpace(out), nil
}

// Collect returns lines introduced since merge-base(ref, HEAD), including
// uncommitted and untracked files, or only staged changes when staged is set.
func Collect(dir, ref string, staged bool) (*Changes, error) {
	if _, err := Git(dir, "rev-parse", "--is-inside-work-tree"); err != nil {
		return nil, fmt.Errorf("%w: %s is not a git repository (use --baseline instead)", ErrDiff, dir)
	}
	c := &Changes{Ref: ref, Staged: staged}
	args := []string{"diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames", "--relative", "--src-prefix=a/", "--dst-prefix=b/"}
	if staged {
		c.Ref = "staged"
		args = append(args, "--cached")
	} else {
		sha, err := resolve(dir, ref)
		if err != nil {
			return nil, fmt.Errorf("%w: %v (fetch it, or use --baseline)", ErrDiff, err)
		}
		base, err := Git(dir, "merge-base", sha, "HEAD")
		if err != nil {
			c.Warnings = append(c.Warnings, fmt.Sprintf("no merge base with %s (shallow clone?); comparing with %s directly", ref, ref))
			base = sha
		}
		c.MergeBase = strings.TrimSpace(base)
		args = append(args, c.MergeBase)
	}
	out, err := Git(dir, append(args, "--")...)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDiff, err)
	}
	c.Lines = ParseUnified(out)
	if !staged {
		others, err := Git(dir, "ls-files", "--others", "--exclude-standard", "-z")
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDiff, err)
		}
		for _, p := range strings.Split(others, "\x00") {
			if p != "" {
				c.Lines[filepath.ToSlash(p)] = map[int]bool{AllLines: true}
			}
		}
	}
	return c, nil
}

// Prefix returns dir relative to the repository top level ("" at the top).
func Prefix(dir string) string {
	out, err := Git(dir, "rev-parse", "--show-prefix")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// MaterializeIndex writes the staged tree to a temporary directory and returns
// the directory matching dir, so staged scans never see unstaged edits.
func MaterializeIndex(dir string) (string, func(), error) {
	top, err := Git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", nil, fmt.Errorf("%w: %s is not a git repository", ErrDiff, dir)
	}
	prefix := Prefix(dir)
	tmp, err := os.MkdirTemp("", "scanbase-index-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmp) }
	if _, err := Git(strings.TrimSpace(top), "checkout-index", "--all", "--prefix="+tmp+string(filepath.Separator)); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("%w: %v", ErrDiff, err)
	}
	sub := filepath.Join(tmp, filepath.FromSlash(prefix))
	if err := os.MkdirAll(sub, 0o700); err != nil {
		cleanup()
		return "", nil, err
	}
	return sub, cleanup, nil
}
