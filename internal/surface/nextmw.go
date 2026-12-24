package surface

import (
	"path"
	"regexp"
	"strings"
)

type mwCover int

const (
	mwUnknown mwCover = iota
	mwCovered
	mwExcluded
)

type nextMW struct {
	auth     bool
	matchers []string
	parsed   bool
}

var (
	reMWMatcher = regexp.MustCompile(`(?s)matcher\s*:\s*(\[[^\]]*\]|['"][^'"]+['"])`)
	reMWString  = regexp.MustCompile(`['"]([^'"]+)['"]`)
	reNegLook   = regexp.MustCompile(`^/\(\(\?!([^)]+)\)\.\*\)$`)
)

func parseNextMiddleware(s *src) (nextMW, bool) {
	text := string(s.text)
	if !reAuthBody.Match(s.text) && !strings.Contains(text, "clerkMiddleware") && !strings.Contains(text, "next-auth/middleware") {
		return nextMW{}, false
	}
	mw := nextMW{auth: true, parsed: true}
	m := reMWMatcher.FindStringSubmatch(text)
	if m == nil {
		// No matcher: Next applies middleware to every path.
		return mw, true
	}
	for _, sm := range reMWString.FindAllStringSubmatch(m[1], -1) {
		mw.matchers = append(mw.matchers, sm[1])
	}
	if len(mw.matchers) == 0 {
		mw.parsed = false
	}
	return mw, true
}

func nextRoutePath(rel string) string {
	rel = strings.TrimPrefix(rel, "/")
	// app/api/admin/route.ts -> /api/admin
	if i := strings.Index(rel, "app/"); i >= 0 {
		p := rel[i+len("app/"):]
		p = strings.TrimSuffix(p, "/"+path.Base(p))
		p = strings.TrimSuffix(p, "/route")
		if p == "route" || p == "" {
			return "/"
		}
		return "/" + p
	}
	if i := strings.Index(rel, "pages/api/"); i >= 0 {
		p := strings.TrimSuffix(rel[i+len("pages/"):], path.Ext(rel))
		return "/" + p
	}
	return "/" + rel
}

func (m nextMW) covers(route string) mwCover {
	if !m.auth {
		return mwExcluded
	}
	if !m.parsed {
		return mwUnknown
	}
	if len(m.matchers) == 0 {
		return mwCovered
	}
	matched := false
	unknown := false
	for _, raw := range m.matchers {
		switch matchNext(raw, route) {
		case mwCovered:
			matched = true
		case mwUnknown:
			unknown = true
		}
	}
	if matched {
		return mwCovered
	}
	if unknown {
		return mwUnknown
	}
	return mwExcluded
}

func matchNext(pattern, route string) mwCover {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return mwUnknown
	}
	// Leading negative lookahead exclusion: /((?!api|_next/static).*)
	if m := reNegLook.FindStringSubmatch(pattern); m != nil {
		for _, ex := range strings.Split(m[1], "|") {
			ex = strings.TrimSpace(ex)
			ex = strings.TrimPrefix(ex, "/")
			if ex == "" {
				continue
			}
			if route == "/"+ex || strings.HasPrefix(route, "/"+ex+"/") || strings.HasPrefix(strings.TrimPrefix(route, "/"), ex) {
				return mwExcluded
			}
		}
		return mwCovered
	}
	if strings.Contains(pattern, "(?") {
		return mwUnknown
	}
	// Convert a Next matcher into a simple prefix / glob check.
	p := pattern
	p = strings.ReplaceAll(p, ":path*", "")
	p = strings.ReplaceAll(p, ":path", "")
	p = strings.TrimSuffix(p, "/")
	if strings.ContainsAny(p, "()*+?[]{}|\\") {
		// Literal path with a trailing wildcard already stripped.
		if strings.HasSuffix(pattern, "/:path*") || strings.HasSuffix(pattern, "/(.*)") {
			base := strings.TrimSuffix(strings.TrimSuffix(pattern, "/:path*"), "/(.*)")
			if route == base || strings.HasPrefix(route, base+"/") {
				return mwCovered
			}
			return mwExcluded
		}
		return mwUnknown
	}
	if route == p || strings.HasPrefix(route, p+"/") || p == "" || p == "/" {
		return mwCovered
	}
	return mwExcluded
}
