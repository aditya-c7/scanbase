package finding

import (
	"bufio"
	"os"
	"strings"
	"unicode/utf8"
)

// LineAt returns the 1-based source line, or empty.
func LineAt(src []byte, line int) string {
	if line < 1 {
		return ""
	}
	sc := bufio.NewScanner(strings.NewReader(string(src)))
	n := 0
	for sc.Scan() {
		n++
		if n == line {
			return sc.Text()
		}
	}
	return ""
}

// Lines returns all source lines.
func Lines(src []byte) []string {
	s := string(src)
	if s == "" {
		return nil
	}
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

// Ignore describes an inline suppression.
type Ignore struct {
	Rule   string
	Reason string
}

// ParseIgnore extracts faultline-ignore / faultline:ignore from a source line.
func ParseIgnore(line string) (Ignore, bool) {
	low := strings.ToLower(line)
	idx := strings.Index(low, "faultline-ignore")
	legacy := false
	if idx < 0 {
		idx = strings.Index(low, "faultline:ignore")
		legacy = idx >= 0
		if idx < 0 {
			idx = strings.Index(low, "faultline: ignore")
			legacy = idx >= 0
		}
	}
	if idx < 0 {
		return Ignore{}, false
	}
	rest := strings.TrimSpace(line[idx:])
	// drop the directive token
	fields := strings.Fields(rest)
	ig := Ignore{Reason: "inline suppression"}
	if legacy {
		if len(fields) > 1 {
			ig.Reason = strings.Join(fields[1:], " ")
		}
		return ig, true
	}
	if len(fields) >= 2 && fields[1] != "--" {
		ig.Rule = fields[1]
	}
	if i := strings.Index(rest, "--"); i >= 0 {
		ig.Reason = strings.TrimSpace(rest[i+2:])
	}
	if ig.Reason == "" {
		ig.Reason = "inline suppression"
	}
	return ig, true
}

// HasIgnore reports whether line or the previous line contains a faultline ignore comment.
func HasIgnore(lines []string, line int) bool {
	_, ok := IgnoreFor(lines, line, "")
	return ok
}

// IgnoreFor returns a matching suppression for a rule on line or the previous line.
func IgnoreFor(lines []string, line int, rule string) (Ignore, bool) {
	check := func(n int) (Ignore, bool) {
		if n < 1 || n > len(lines) {
			return Ignore{}, false
		}
		ig, ok := ParseIgnore(lines[n-1])
		if !ok {
			return Ignore{}, false
		}
		if ig.Rule != "" && rule != "" && !strings.EqualFold(ig.Rule, rule) {
			return Ignore{}, false
		}
		return ig, true
	}
	if ig, ok := check(line); ok {
		return ig, true
	}
	return check(line - 1)
}

// IsBinary reports whether data looks non-text.
func IsBinary(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	if !utf8.Valid(data[:n]) {
		// allow some invalid utf8 in source, but NUL is a strong binary signal
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

// ReadFileLimited reads a file up to max bytes.
func ReadFileLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > max {
		return nil, errTooLarge
	}
	buf := make([]byte, st.Size())
	_, err = f.Read(buf)
	if err != nil && st.Size() > 0 {
		// fall back to os.ReadFile for short reads
		return os.ReadFile(path)
	}
	return buf, nil
}

type tooLargeError struct{}

func (tooLargeError) Error() string { return "file too large" }

var errTooLarge = tooLargeError{}

// IsTooLarge reports the skip error.
func IsTooLarge(err error) bool { return err == errTooLarge }
