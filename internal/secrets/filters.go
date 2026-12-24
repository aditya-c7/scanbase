package secrets

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

var (
	reUUID    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex     = regexp.MustCompile(`^(?:0x)?[0-9a-fA-F]+$`)
	reSRI     = regexp.MustCompile(`^(?:sha(?:1|256|384|512)-[A-Za-z0-9+/=]+|h1:[A-Za-z0-9+/=]+|sha(?:256|512):[0-9a-f]+)$`)
	reDotted  = regexp.MustCompile(`^[A-Za-z_]\w{0,30}(?:\.[A-Za-z_][\w\-]{0,30})+$`)
	reHeader  = regexp.MustCompile(`^[Xx]-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+$`)
	reVersion = regexp.MustCompile(`^[\^~>=<v ]*\d+(?:\.\d+)+(?:[-+][\w.\-]+)?$`)
	reBotUA   = regexp.MustCompile(`(?i)(?:mozilla/|applewebkit|safari/\d|curl/\d|[a-z]+(?:bot|crawler|spider)(?:\b|/|-user\b)|(?:^|[-_ ])(?:bot|crawler|spider|user-agent)\b|^(?:claude|chatgpt|gptbot|perplexity|google|anthropic)-[a-z]+)`)
	reSetting = regexp.MustCompile(`^[A-Za-z_][\w.\-]*=(?:true|false|trust|none|null|on|off|yes|no)$`)
	reWords   = regexp.MustCompile(`^[A-Za-z]+(?:[-_.: /][A-Za-z]+)*$`)
)

// notASecret explains why a generically matched value is not a credential, or "".
func notASecret(val string) string {
	switch {
	case reUUID.MatchString(val):
		return "UUID"
	case reSRI.MatchString(val):
		return "integrity hash"
	case strings.HasPrefix(val, "data:") || strings.HasPrefix(val, "iVBOR") || strings.HasPrefix(val, "/9j/") || strings.HasPrefix(val, "R0lGOD") || strings.HasPrefix(val, "PHN2Z"):
		return "data URI"
	case strings.Contains(val, "://") || strings.HasPrefix(val, "./") || strings.HasPrefix(val, "../") || strings.HasPrefix(val, "/") || strings.HasPrefix(val, "~/"):
		return "URL or path"
	case reBotUA.MatchString(val):
		return "user agent or bot name"
	case reHeader.MatchString(val):
		return "HTTP header name"
	case reVersion.MatchString(val):
		return "version string"
	case reWords.MatchString(val):
		return "words or identifier"
	case reSetting.MatchString(val):
		return "configuration setting"
	case strings.HasPrefix(val, "(?"):
		return "regular expression"
	case reDotted.MatchString(val):
		return "dotted identifier"
	case strings.ContainsAny(val, " \t"):
		return "prose"
	}
	return ""
}

func charClasses(s string) int {
	var lower, upper, digit, symbol int
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			lower = 1
		case unicode.IsUpper(r):
			upper = 1
		case unicode.IsDigit(r):
			digit = 1
		default:
			symbol = 1
		}
	}
	return lower + upper + digit + symbol
}

// keywordSegment returns the credential keyword an identifier is built from, or
// "". Whole segments are compared, so "uaTokens" and "author" do not match.
func keywordSegment(ident string) string {
	var segs []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			segs = append(segs, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(ident)
	for i, r := range rs {
		switch {
		case r == '_' || r == '-' || r == '.':
			flush()
			continue
		case unicode.IsUpper(r) && i > 0 && (unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]))):
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	for i, s := range segs {
		s = strings.TrimRight(s, "0123456789")
		switch s {
		case "secret", "token", "password", "passwd", "pwd", "auth", "credential", "credentials", "apikey", "privatekey", "secretkey", "apisecret", "authtoken", "accesstoken", "clientsecret":
			return s
		case "key":
			if i > 0 {
				switch segs[i-1] {
				case "api", "private", "secret", "access", "auth", "encryption", "signing", "master":
					return segs[i-1] + " key"
				}
			}
		}
	}
	return ""
}

// isDocs reports prose files, where generic assignments are usually examples.
// Provider token rules still apply there at full strength.
func isDocs(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".mdx", ".rst", ".adoc":
		return true
	}
	return false
}

// genericSkip reports file types where entropy matching is only noise.
func genericSkip(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".css", ".scss", ".less", ".svg", ".map":
		return true
	}
	return false
}
