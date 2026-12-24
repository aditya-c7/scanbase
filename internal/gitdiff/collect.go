package gitdiff

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// AllLines marks a file whose every line is new (untracked).
const AllLines = -1

// ErrDiff wraps failures to compute a diff (not a repository, unknown ref).
var ErrDiff = errors.New("diff mode unavailable")

// Changes is the set of changed lines, keyed by scan-root relative path.
type Changes struct {
	Lines      ChangedLines
	Ref        string
	MergeBase  string
	Staged     bool
	Warnings   []string
	Incomplete bool
	Renames    map[string]string // old path -> new path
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
			c.Incomplete = true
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
	c.Renames = parseRenames(dir, staged, c.MergeBase)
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

func parseRenames(dir string, staged bool, mergeBase string) map[string]string {
	args := []string{"diff", "--name-status", "-M", "--no-ext-diff", "--no-textconv", "--relative"}
	if staged {
		args = append(args, "--cached")
	} else if mergeBase != "" {
		args = append(args, mergeBase)
	}
	out, err := Git(dir, append(args, "--")...)
	if err != nil {
		return nil
	}
	renames := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) == 3 && strings.HasPrefix(fields[0], "R") {
			renames[filepath.ToSlash(fields[1])] = filepath.ToSlash(fields[2])
		}
	}
	return renames
}

// Prefix returns dir relative to the repository top level ("" at the top).
func Prefix(dir string) string {
	out, err := Git(dir, "rev-parse", "--show-prefix")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}
