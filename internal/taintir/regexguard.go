package taintir

import (
	"strings"
	"unicode"
)

// regexGuard reports whether a regex literal is a safe allowlist for shell or
// path sinks. Flags other than i and u are rejected: /m lets ^$ match a line
// inside a multi-line payload, and /g mutates lastIndex.
func regexGuard(lit string) (shell, path bool) {
	pat, flags, ok := splitRegex(lit)
	if !ok {
		return false, false
	}
	for _, f := range flags {
		if f != 'i' && f != 'u' {
			return false, false
		}
	}
	if !strings.HasPrefix(pat, "^") || !strings.HasSuffix(pat, "$") {
		return false, false
	}
	body := pat[1 : len(pat)-1]
	if body == "" || strings.Contains(body, "|") || strings.Contains(body, "[^") {
		return false, false
	}
	if !safeClass(body) {
		return false, false
	}
	shell = !strings.ContainsAny(body, ";&|$`<>(){}\\\"'\n")
	path = shell && !strings.Contains(body, ".") && !strings.Contains(body, "/") && !strings.Contains(body, "\\")
	return shell, path
}

func splitRegex(lit string) (pat, flags string, ok bool) {
	lit = strings.TrimSpace(lit)
	if len(lit) < 2 || lit[0] != '/' {
		return "", "", false
	}
	end := strings.LastIndexByte(lit, '/')
	if end <= 0 {
		return "", "", false
	}
	return lit[1:end], lit[end+1:], true
}

func safeClass(body string) bool {
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '\\' {
			if i+1 >= len(body) {
				return false
			}
			n := body[i+1]
			if n == 'd' || n == 'w' || n == 's' || n == '-' || n == '.' {
				i++
				continue
			}
			return false
		}
		if c == '[' {
			j := strings.IndexByte(body[i:], ']')
			if j < 0 {
				return false
			}
			cls := body[i+1 : i+j]
			if strings.ContainsAny(cls, ";|&$`/\\.") {
				return false
			}
			i += j
			continue
		}
		if c == '+' || c == '*' || c == '?' || c == '{' || c == '}' || c == ',' || c == '-' || c == '_' {
			continue
		}
		if unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c)) {
			continue
		}
		return false
	}
	return true
}
