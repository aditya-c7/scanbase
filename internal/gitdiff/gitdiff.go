package gitdiff

import (
	"bufio"
	"bytes"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/secrets"
)

// ChangedLines maps relative slash paths to added/modified line numbers.
type ChangedLines map[string]map[int]bool

// Diff returns added/modified lines since merge-base(ref, HEAD).
func Diff(root, ref string) (ChangedLines, error) {
	c, err := Collect(root, ref, false)
	if err != nil {
		return nil, err
	}
	return c.Lines, nil
}

// ParseUnified parses a unified diff into added line numbers on the new file.
func ParseUnified(diff string) ChangedLines {
	out := ChangedLines{}
	var file string
	newLine, oldLeft, newLeft := 0, 0, 0
	for _, line := range strings.Split(diff, "\n") {
		inHunk := oldLeft > 0 || newLeft > 0
		if !inHunk && strings.HasPrefix(line, "+++ ") {
			p := strings.TrimSuffix(strings.TrimPrefix(line, "+++ "), "\t")
			if p == "/dev/null" {
				file = ""
				continue
			}
			file = filepath.ToSlash(strings.TrimPrefix(p, "b/"))
			if out[file] == nil {
				out[file] = map[int]bool{}
			}
			continue
		}
		if strings.HasPrefix(line, "@@") {
			// @@ -a,b +c,d @@
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			_, oldLeft = hunkRange(fields[1])
			newLine, newLeft = hunkRange(fields[2])
			continue
		}
		if !inHunk || line == "" {
			continue
		}
		switch line[0] {
		case '+':
			if file != "" {
				out[file][newLine] = true
			}
			newLine++
			newLeft--
		case '-':
			oldLeft--
		case '\\':
		default:
			newLine++
			oldLeft--
			newLeft--
		}
	}
	return out
}

func hunkRange(s string) (start, count int) {
	s = strings.TrimLeft(s, "+-")
	count = 1
	if a, b, ok := strings.Cut(s, ","); ok {
		s = a
		count, _ = strconv.Atoi(b)
	}
	start, _ = strconv.Atoi(s)
	return start, count
}

var manifests = map[string]bool{
	"package.json": true, "package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"bun.lock": true, "bun.lockb": true, "go.mod": true, "go.sum": true, "requirements.txt": true, "pyproject.toml": true,
	"poetry.lock": true, "uv.lock": true, "pipfile": true, "pipfile.lock": true, "cargo.toml": true, "cargo.lock": true,
	"gemfile": true, "gemfile.lock": true,
}

func manifestChanged(dirOf string, changed ChangedLines) bool {
	for p := range changed {
		if manifests[strings.ToLower(path.Base(p))] && path.Dir(p) == dirOf {
			return true
		}
	}
	return false
}

// Introduced reports whether a finding was introduced by the changed lines.
// Paths are compared exactly; there is no suffix matching.
func Introduced(f finding.Finding, changed ChangedLines) bool {
	rel := path.Clean(filepath.ToSlash(f.File))
	hit := func(file string, line int) bool {
		m, ok := changed[path.Clean(filepath.ToSlash(file))]
		return ok && (m[AllLines] || m[line])
	}
	if hit(f.File, f.Line) {
		return true
	}
	if f.EndLine > f.Line && f.EndLine-f.Line < 200 {
		for l := f.Line + 1; l <= f.EndLine; l++ {
			if hit(f.File, l) {
				return true
			}
		}
	}
	for _, st := range f.Trace {
		if hit(st.File, st.Line) {
			return true
		}
	}
	// File-level findings follow their manifest, lockfile or config file.
	if f.Category == finding.CatDependency || f.Category == finding.CatSupply || strings.HasPrefix(f.RuleID, "osv.") {
		return manifestChanged(path.Dir(rel), changed)
	}
	if _, ok := changed[rel]; ok {
		switch {
		case f.Line <= 0:
			return true
		case f.Line == 1 && (f.Category == finding.CatDocker || f.Category == finding.CatK8s || f.Category == finding.CatToxic):
			return true
		}
	}
	return false
}

// Filter keeps findings introduced by the changed lines.
func Filter(fs []finding.Finding, changed ChangedLines, root string) []finding.Finding {
	if changed == nil {
		return fs
	}
	out := make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		if Introduced(f, changed) {
			out = append(out, f)
		}
	}
	return out
}

// HistorySecrets scans recent git log patches for secrets.
func HistorySecrets(root string, maxCommits int) ([]finding.Finding, error) {
	ms, err := HistoryMatches(root, maxCommits)
	var fs []finding.Finding
	for _, m := range ms {
		fs = append(fs, m.Finding)
	}
	return fs, err
}

// HistoryMatches scans added lines of git history. Findings carry the real line
// number in the newest commit that added the value and say whether the value is
// still present at HEAD ("active") or only in history ("historical").
func HistoryMatches(root string, maxCommits int) ([]secrets.Match, error) {
	args := []string{"-C", root, "-c", "core.quotePath=false", "log", "-p", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=0", "--pretty=format:COMMIT %H"}
	if maxCommits > 0 {
		args = append(args, "-n", strconv.Itoa(maxCommits))
	}
	cmd := exec.Command("git", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git log: %v", err)
	}

	byKey := map[string]int{}
	var out []secrets.Match
	var file, commit string
	var block []string // consecutive added lines, so multi-line keys stay whole
	line, start := 0, 0
	inHunk := false
	flush := func() {
		if len(block) == 0 {
			return
		}
		for _, m := range secrets.ScanMatches(file, []byte(strings.Join(block, "\n"))) {
			f := &m.Finding
			f.Line += start - 1
			f.RuleID = "secret.history." + strings.TrimPrefix(f.RuleID, "secret.")
			key := f.RuleID + "\x00" + file + "\x00" + m.Value
			if i, ok := byKey[key]; ok { // log order is newest first
				out[i].Finding.FirstSeen = short(commit)
				continue
			}
			f.Title = "secret in git history: " + f.Title
			f.Description = "This credential appeared in commit " + short(commit) + " and may still be recoverable from history."
			f.File = file
			f.Evidence = append(f.Evidence, "seen in commit "+short(commit))
			f.FirstSeen, f.LastSeen = short(commit), short(commit)
			f.Fingerprint = finding.StableFingerprint(*f)
			byKey[key] = len(out)
			out = append(out, m)
		}
		block = block[:0]
	}

	rd := bufio.NewReaderSize(stdout, 1<<16)
	for {
		text, rerr := rd.ReadString('\n')
		text = strings.TrimRight(text, "\r\n")
		switch {
		case strings.HasPrefix(text, "COMMIT "):
			flush()
			commit, inHunk = strings.TrimPrefix(text, "COMMIT "), false
		case strings.HasPrefix(text, "diff --git "):
			flush()
			inHunk = false
		case !inHunk && strings.HasPrefix(text, "+++ "):
			file = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(text, "+++ "), "b/"), "\t")
		case strings.HasPrefix(text, "@@"):
			flush()
			inHunk = true
			if i := strings.Index(text, "+"); i >= 0 {
				rest := text[i+1:]
				if j := strings.IndexAny(rest, " ,"); j >= 0 {
					rest = rest[:j]
				}
				line, _ = strconv.Atoi(rest)
			}
		case inHunk && strings.HasPrefix(text, "+"):
			if len(block) == 0 {
				start = line
			}
			if len(text) > 20000 {
				block = append(block, "")
			} else {
				block = append(block, text[1:])
			}
			line++
		}
		if rerr != nil {
			break
		}
	}
	flush()
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git log: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	markHead(root, out)
	return out, nil
}

// markHead tags each match as active or historical. Values are passed to git on
// stdin so they never appear in the process list.
func markHead(root string, ms []secrets.Match) {
	present := map[string]bool{}
	for _, m := range ms {
		needle := m.Value
		if i := strings.LastIndex(needle, " "); strings.HasPrefix(needle, "-----BEGIN") && i >= 0 {
			needle = needle[i+1:]
		}
		if needle == "" || present[needle] {
			continue
		}
		cmd := exec.Command("git", "-C", root, "grep", "-q", "-F", "-f", "-", "HEAD", "--")
		cmd.Stdin = strings.NewReader(needle + "\n")
		present[needle] = cmd.Run() == nil
	}
	for i := range ms {
		needle := ms[i].Value
		if j := strings.LastIndex(needle, " "); strings.HasPrefix(needle, "-----BEGIN") && j >= 0 {
			needle = needle[j+1:]
		}
		f := &ms[i].Finding
		if present[needle] {
			f.SecretStatus = "active"
			f.Evidence = append(f.Evidence, "still present at HEAD")
		} else {
			f.SecretStatus = "historical"
			f.Title += " (historical only)"
			f.Evidence = append(f.Evidence, "removed from HEAD but recoverable from git history")
		}
	}
}

func short(c string) string {
	if len(c) > 8 {
		return c[:8]
	}
	return c
}
