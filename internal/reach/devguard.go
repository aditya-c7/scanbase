package reach

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/lex"
)

var (
	reDevCond = regexp.MustCompile(`(?i)(?:process\.env\.)?NODE_ENV\s*!==?\s*['"]production['"]|(?:process\.env\.)?NODE_ENV\s*===?\s*['"]development['"]|import\.meta\.env\.DEV\b`)
	reIfHead  = regexp.MustCompile(`\bif\s*\(`)
)

// DevOnlyLine reports whether line n (1-based) sits inside a development-only
// guard. Comments and strings are ignored. A condition that uses || is unknown
// and does not hide a production import.
func DevOnlyLine(rel string, lines []string, n int) bool {
	if n < 1 || n > len(lines) {
		return false
	}
	src := strings.Join(lines, "\n")
	ext := strings.ToLower(filepath.Ext(rel))
	var mask []byte
	switch ext {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		mask = lex.CodeMask(lex.LangJS, []byte(src))
	case ".py":
		mask = lex.CodeMask(lex.LangPython, []byte(src))
	}
	code := maskedCode(src, mask)
	return lineInDevGuard(code, n)
}

func maskedCode(src string, mask []byte) string {
	if mask == nil {
		return src
	}
	b := []byte(src)
	for i := range b {
		if i < len(mask) && mask[i] != b[i] && b[i] != '\n' && b[i] != '\r' {
			b[i] = ' '
		}
	}
	return string(b)
}

func lineInDevGuard(code string, line int) bool {
	lines := strings.Split(code, "\n")
	depth := 0
	devDepth := []int{}
	for i, l := range lines {
		trim := strings.TrimSpace(l)
		if loc := reIfHead.FindStringIndex(l); loc != nil {
			cond, ok := parenBody(l[loc[1]-1:])
			if ok && isDevCondition(cond) && !strings.Contains(cond, "||") {
				devDepth = append(devDepth, depth)
			} else if ok && strings.Contains(cond, "||") && reDevCond.MatchString(cond) {
				// || makes the guard unknown: do not treat as dev-only
			}
		}
		if i+1 == line {
			return len(devDepth) > 0
		}
		depth += strings.Count(l, "{") - strings.Count(l, "}")
		if strings.HasPrefix(trim, "}") || strings.Contains(l, "}") {
			for len(devDepth) > 0 && depth <= devDepth[len(devDepth)-1] {
				devDepth = devDepth[:len(devDepth)-1]
			}
		}
		// Python: indent-based if
		if strings.HasPrefix(trim, "if ") && strings.HasSuffix(trim, ":") {
			cond := strings.TrimSuffix(strings.TrimPrefix(trim, "if "), ":")
			if isDevCondition(cond) && !strings.Contains(cond, " or ") {
				devDepth = append(devDepth, indentOf(l))
			}
		}
	}
	return false
}

func indentOf(l string) int {
	return len(l) - len(strings.TrimLeft(l, " \t"))
}

func parenBody(s string) (string, bool) {
	if s == "" || s[0] != '(' {
		return "", false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[1:i], true
			}
		}
	}
	return "", false
}

func isDevCondition(cond string) bool {
	cond = strings.TrimSpace(cond)
	if cond == "" || strings.Contains(cond, "||") || strings.Contains(cond, " or ") {
		return false
	}
	// Whole condition or an && conjunct must be the dev test.
	parts := splitAnd(cond)
	dev := false
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "!")
		if reDevCond.MatchString(p) {
			dev = true
			continue
		}
		// Unrelated conjunct is allowed; the import still only runs in dev
		// when a dev conjunct is present and there is no ||.
	}
	return dev && reDevCond.MatchString(cond)
}

func splitAnd(cond string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(cond); i++ {
		switch cond[i] {
		case '(':
			depth++
		case ')':
			depth--
		case '&':
			if depth == 0 && i+1 < len(cond) && cond[i+1] == '&' {
				parts = append(parts, cond[start:i])
				start = i + 2
				i++
			}
		}
	}
	parts = append(parts, cond[start:])
	return parts
}
