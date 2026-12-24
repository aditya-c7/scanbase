package gitdiff

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
	"github.com/aditya-c7/faultline/internal/secrets"
)

// ChangedLines maps relative slash paths to added/modified line numbers.
type ChangedLines map[string]map[int]bool

// Diff returns added/modified lines versus ref.
func Diff(root, ref string) (ChangedLines, error) {
	cmd := exec.Command("git", "-C", root, "diff", "--unified=0", "--no-color", ref)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git diff %s: %v: %s", ref, err, strings.TrimSpace(stderr.String()))
	}
	return ParseUnified(stdout.String()), nil
}

// ParseUnified parses a unified diff into added line numbers on the new file.
func ParseUnified(diff string) ChangedLines {
	out := ChangedLines{}
	var file string
	newLine := 0
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+++ ") {
			p := strings.TrimPrefix(line, "+++ ")
			p = strings.TrimPrefix(p, "b/")
			if p == "/dev/null" {
				file = ""
				continue
			}
			file = filepath.ToSlash(p)
			if out[file] == nil {
				out[file] = map[int]bool{}
			}
			continue
		}
		if strings.HasPrefix(line, "@@") {
			// @@ -a,b +c,d @@
			plus := strings.Index(line, "+")
			if plus < 0 {
				continue
			}
			rest := line[plus+1:]
			end := strings.IndexAny(rest, " ,")
			if end < 0 {
				end = len(rest)
			}
			n, _ := strconv.Atoi(rest[:end])
			newLine = n
			continue
		}
		if file == "" {
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			out[file][newLine] = true
			newLine++
			continue
		}
		if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			continue
		}
		if strings.HasPrefix(line, "\\") {
			continue
		}
		newLine++
	}
	return out
}

// Filter keeps findings whose file/line is in the diff. File-level findings (line 0/1 with no snippet match) are kept if the file changed.
func Filter(fs []finding.Finding, changed ChangedLines, root string) []finding.Finding {
	if changed == nil {
		return fs
	}
	out := make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		rel := filepath.ToSlash(f.File)
		lines, ok := changed[rel]
		if !ok {
			// try basename match
			for k, v := range changed {
				if strings.HasSuffix(rel, k) || strings.HasSuffix(k, rel) {
					lines = v
					ok = true
					break
				}
			}
		}
		if !ok {
			continue
		}
		if f.Line <= 0 || lines[f.Line] {
			out = append(out, f)
			continue
		}
		// keep if any trace step is on a changed line
		keep := false
		for _, st := range f.Trace {
			tr := filepath.ToSlash(st.File)
			if m, ok := changed[tr]; ok && m[st.Line] {
				keep = true
				break
			}
		}
		if keep {
			out = append(out, f)
		}
	}
	_ = root
	return out
}

// HistorySecrets scans recent git log patches for secrets.
func HistorySecrets(root string, maxCommits int) ([]finding.Finding, error) {
	args := []string{"-C", root, "log", "-p", "--no-color", "--pretty=format:COMMIT %H"}
	if maxCommits > 0 {
		args = append(args, "-n", strconv.Itoa(maxCommits))
	}
	cmd := exec.Command("git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git log: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	type seen struct {
		f     finding.Finding
		first string
		last  string
	}
	byFP := map[string]*seen{}
	var order []string
	var file string
	commit := ""
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, "COMMIT ") {
			commit = strings.TrimPrefix(line, "COMMIT ")
			continue
		}
		if strings.HasPrefix(line, "+++ ") {
			file = strings.TrimPrefix(strings.TrimPrefix(line, "+++ "), "b/")
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			hits := secrets.ScanText(file, line[1:])
			for i := range hits {
				hits[i].RuleID = "secret.history." + strings.TrimPrefix(hits[i].RuleID, "secret.")
				hits[i].Title = "secret in git history: " + hits[i].Title
				hits[i].Description = "This credential appeared in commit " + short(commit) + " and may still be recoverable from history."
				hits[i].File = file
				hits[i].Line = 1
				hits[i].Evidence = append(hits[i].Evidence, "seen in commit "+short(commit))
				fp := finding.StableFingerprint(hits[i])
				if prev, ok := byFP[fp]; ok {
					prev.last = commit
					prev.f.LastSeen = short(commit)
					continue
				}
				hits[i].FirstSeen = short(commit)
				hits[i].LastSeen = short(commit)
				hits[i].Fingerprint = fp
				byFP[fp] = &seen{f: hits[i], first: commit, last: commit}
				order = append(order, fp)
			}
		}
	}
	fs := make([]finding.Finding, 0, len(order))
	for _, fp := range order {
		fs = append(fs, byFP[fp].f)
	}
	return fs, nil
}

func short(c string) string {
	if len(c) > 8 {
		return c[:8]
	}
	return c
}
