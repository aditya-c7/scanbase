// Package webcfg checks web and API security configuration in source and deploy files.
package webcfg

import (
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/surface"
)

const (
	high = finding.ConfidenceHigh
	med  = finding.ConfidenceMedium
	low  = finding.ConfidenceLow
)

type file struct {
	cfgparse.File
	text []byte // comments and docstrings blanked
	code []byte // strings blanked too
}

type scan struct {
	files    []file
	byRel    map[string]*file
	surf     surface.Report
	projects cfgparse.Projects
	out      []finding.Finding
	seen     map[string]bool
}

func (s *scan) add(f *file, line int, rule string, sev finding.Severity, conf finding.Confidence, cat finding.Category, cwe, title, desc, fix string) {
	k := rule + "|" + f.Rel + "|" + strconv.Itoa(line)
	if s.seen[k] {
		return
	}
	s.seen[k] = true
	s.out = append(s.out, f.Issue(line, rule, sev, conf, cat, cwe, title, desc, fix))
}

func (f *file) line(off int) int { return cfgparse.LineOf(f.text, off) }

// call returns the text of the bracketed group opening at open.
func (f *file) call(open int) string {
	return string(f.text[open : cfgparse.Match(f.code, open)+1])
}

// Analyze runs every web and API configuration rule.
func Analyze(files []cfgparse.File, surf surface.Report) []finding.Finding {
	files = append([]cfgparse.File(nil), files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	rels := make([]string, len(files))
	for i, f := range files {
		rels[i] = f.Rel
	}
	s := &scan{surf: surf, projects: cfgparse.NewProjects(rels), seen: map[string]bool{}, byRel: map[string]*file{}}
	for _, f := range files {
		if cfgparse.NonProduction(f.Rel) || strings.HasSuffix(f.Rel, ".md") {
			continue
		}
		s.files = append(s.files, file{File: f, text: cfgparse.StripComments(f.Rel, f.Content), code: cfgparse.CodeOnly(f.Rel, f.Content)})
	}
	for i := range s.files {
		s.byRel[s.files[i].Rel] = &s.files[i]
	}
	for i := range s.files {
		f := &s.files[i]
		ext := path.Ext(f.Rel)
		switch ext {
		case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
			s.corsJS(f)
			s.cookiesJS(f)
			s.graphql(f)
			s.serviceRole(f)
		case ".py":
			s.python(f)
		case ".go":
			s.golang(f)
		case ".rules", ".json":
			s.firebase(f)
		}
		s.env(f)
		s.publicEnv(f)
	}
	s.routes()
	s.supabaseRLS()
	s.nextjs()
	return s.out
}

// ---- CORS

var (
	reCreds          = regexp.MustCompile(`\bcredentials\s*:\s*true\b`)
	reCorsCall       = regexp.MustCompile(`\bcors\s*(\()`)
	reReflectJS      = regexp.MustCompile(`\borigin\s*:\s*true\b|callback\(\s*null\s*,\s*true\s*\)|cb\(\s*null\s*,\s*true\s*\)|origin\s*:\s*(req|request)\.headers\.origin|origin\s*:\s*\(?\s*\w*\s*\)?\s*=>\s*true`)
	reStarJS         = regexp.MustCompile(`\borigin\s*:\s*['"]\*['"]|\bcors\(\s*\)`)
	reACAOReflect    = regexp.MustCompile(`(?i)Access-Control-Allow-Origin['"]\s*[,:]\s*(req|request)\.headers(\.origin|\[['"]origin['"]\]|\.get\(['"]origin['"]\))`)
	reACAC           = regexp.MustCompile(`(?i)Access-Control-Allow-Credentials['"]\s*[,:]\s*['"]?true`)
	reOriginCallback = regexp.MustCompile(`\b(callback|cb)\(`)
	reOriginGuard    = regexp.MustCompile(`(?i)(includes|indexOf|has|test|startsWith|endsWith|===)`)
)

func (s *scan) reflect(f *file, line int) {
	s.add(f, line, "web.cors-reflect-credentials", finding.SeverityHigh, high, finding.CatWebConfig, "CWE-942", "CORS reflects any origin with credentials", "Any website can make authenticated requests and read the responses.", "Allowlist exact origins.")
}

// enclosing returns the offset of the "{" containing off.
func enclosing(code []byte, off int) int {
	depth := 0
	for i := off - 1; i >= 0; i-- {
		switch code[i] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func (s *scan) corsJS(f *file) {
	for _, m := range reCreds.FindAllIndex(f.code, -1) {
		open := enclosing(f.code, m[0])
		if open < 0 {
			continue
		}
		block := f.call(open)
		switch {
		case reReflectJS.MatchString(block) && !(reOriginCallback.MatchString(block) && reOriginGuard.MatchString(block)):
			s.reflect(f, f.line(m[0]))
		case reStarJS.MatchString(block):
			s.add(f, f.line(m[0]), "web.cors-wildcard-credentials", finding.SeverityMedium, high, finding.CatWebConfig, "CWE-942", "CORS wildcard origin with credentials", "Browsers reject this pair; the intent is unsafe and tends to get 'fixed' by reflecting the origin.", "Allowlist origins.")
		}
	}
	if m := reACAOReflect.FindIndex(f.text); m != nil && reACAC.Match(f.text) {
		s.reflect(f, f.line(m[0]))
	}
	for _, m := range reCorsCall.FindAllSubmatchIndex(f.code, -1) {
		args := f.call(m[2])
		if !reCreds.MatchString(args) && regexp.MustCompile(`\borigin\s*:\s*['"]\*['"]`).MatchString(args) {
			s.add(f, f.line(m[0]), "web.cors-wildcard", finding.SeverityLow, med, finding.CatWebConfig, "CWE-942", "CORS allows every origin", "Fine for public data only.", "Restrict origins if responses are sensitive.")
		}
	}
}

// ---- cookies

var (
	reCookieSet  = regexp.MustCompile(`(?:\b(?:res|response|reply)\.cookie|\bcookies\(\)\.set|\b(?:res|response)\.cookies\.set)\s*(\()`)
	reCookieName = regexp.MustCompile(`^\(\s*['"\x60]([^'"\x60]*)['"\x60]`)
	reAuthCookie = regexp.MustCompile(`(?i)(^|[_\-.])(sess|session|auth|token|jwt|sid|refresh|access)([_\-.]|$)|session|token|jwt|connect\.sid`)
)

func (s *scan) cookie(f *file, line int, opts string, python bool) {
	httpOnly, secure, sameNone := "httpOnly", "secure", regexp.MustCompile(`(?i)same_?site["']?\s*[:=]\s*["']none["']`)
	if python {
		httpOnly = "httponly"
	}
	on := func(k string) bool {
		m := regexp.MustCompile(`\b` + k + `["']?\s*[:=]\s*([^,}\)\n]+)`).FindStringSubmatch(opts)
		if m == nil {
			// Shorthand property such as { secure }.
			return regexp.MustCompile(`[{,]\s*` + k + `\s*[,}]`).MatchString(opts)
		}
		v := strings.TrimSpace(m[1])
		return v != "false" && v != "False" && v != "0"
	}
	hasSecure := on(secure)
	if !on(httpOnly) {
		sev := finding.SeverityMedium
		if !hasSecure {
			sev = finding.SeverityHigh
		}
		s.add(f, line, "web.cookie-missing-httponly", sev, high, finding.CatCookie, "CWE-1004", "Session cookie without HttpOnly", "Script injected into the page can read the session.", "Set HttpOnly.")
	}
	if !hasSecure {
		s.add(f, line, "web.cookie-missing-secure", finding.SeverityMedium, high, finding.CatCookie, "CWE-614", "Session cookie without Secure", "The cookie can travel over plain HTTP.", "Set Secure.")
		if sameNone.MatchString(opts) {
			s.add(f, line, "web.cookie-samesite-none-insecure", finding.SeverityMedium, high, finding.CatCookie, "CWE-1275", "SameSite=None without Secure", "Browsers reject or leak this cookie.", "Use Lax, or None with Secure.")
		}
	}
}

// splitArgs splits a "(a, b, c)" group at depth zero.
func splitArgs(code []byte, open int) [][2]int {
	end := cfgparse.Match(code, open)
	var out [][2]int
	start, depth := open+1, 0
	for i := open + 1; i < end; i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, [2]int{start, i})
				start = i + 1
			}
		}
	}
	return append(out, [2]int{start, end})
}

func (s *scan) cookiesJS(f *file) {
	for _, m := range reCookieSet.FindAllSubmatchIndex(f.code, -1) {
		args := splitArgs(f.code, m[2])
		name := reCookieName.FindStringSubmatch(f.call(m[2]))
		if name == nil || !reAuthCookie.MatchString(name[1]) || len(args) < 2 {
			continue
		}
		opts := ""
		if len(args) > 2 {
			opts = strings.TrimSpace(string(f.text[args[2][0]:args[2][1]]))
		}
		switch {
		case opts == "":
			s.cookie(f, f.line(m[0]), "{}", false)
		case strings.HasPrefix(opts, "{") && !strings.Contains(opts, "..."):
			s.cookie(f, f.line(m[0]), opts, false)
		default:
			s.add(f, f.line(m[0]), "web.cookie-options-unresolved", finding.SeverityLow, low, finding.CatCookie, "CWE-1004", "Session cookie options could not be resolved", "Verify HttpOnly, Secure and SameSite where the options are defined.", "Confirm the flags.")
		}
	}
}

// ---- Python

var (
	rePyCORS    = regexp.MustCompile(`\b(add_middleware\s*\(\s*CORSMiddleware|CORS)\b`)
	rePyCookie  = regexp.MustCompile(`\.set_cookie\s*(\()`)
	rePyDebug   = regexp.MustCompile(`(?m)\b(app|application)\.run\([^)\n]*\bdebug\s*=\s*True|^\s*app\.debug\s*=\s*True`)
	reDjangoDbg = regexp.MustCompile(`(?m)^DEBUG\s*=\s*True\b`)
	rePyCreds   = regexp.MustCompile(`\b(allow_credentials|supports_credentials)\s*=\s*True\b`)
	rePyStar    = regexp.MustCompile(`allow_origins\s*=\s*\[[^\]]*["']\*["']|allow_origin_regex\s*=\s*r?["']\.\*["']|origins\s*=\s*\[?\s*["']\*["']`)
)

func (s *scan) python(f *file) {
	for _, m := range rePyCORS.FindAllIndex(f.code, -1) {
		open := strings.IndexByte(string(f.code[m[0]:]), '(')
		if open < 0 {
			continue
		}
		args := f.call(m[0] + open)
		flaskDefault := strings.HasPrefix(string(f.code[m[0]:]), "CORS") && !strings.Contains(args, "origins")
		switch {
		case rePyCreds.MatchString(args) && (rePyStar.MatchString(args) || flaskDefault):
			s.reflect(f, f.line(m[0]))
		case rePyStar.MatchString(args):
			s.add(f, f.line(m[0]), "web.cors-wildcard", finding.SeverityLow, med, finding.CatWebConfig, "CWE-942", "CORS allows every origin", "Fine for public data only.", "Restrict origins if responses are sensitive.")
		}
	}
	for _, m := range rePyCookie.FindAllSubmatchIndex(f.code, -1) {
		args := f.call(m[2])
		kv := regexp.MustCompile(`^\(\s*(?:key\s*=\s*)?["']([^"']+)["']`).FindStringSubmatch(args)
		if kv != nil && reAuthCookie.MatchString(kv[1]) && !strings.Contains(args, "**") {
			s.cookie(f, f.line(m[0]), args, true)
		}
	}
	if m := rePyDebug.FindIndex(f.code); m != nil {
		s.add(f, f.line(m[0]+1), "web.debug-mode", finding.SeverityHigh, high, finding.CatWebConfig, "CWE-489", "Flask debug mode enabled", "The Werkzeug debugger allows code execution.", "Disable debug in production.")
	}
	if base := path.Base(f.Rel); strings.Contains(base, "settings") || strings.Contains(f.Rel, "settings/") {
		if m := reDjangoDbg.FindIndex(f.code); m != nil && !strings.Contains(base, "dev") && !strings.Contains(base, "local") {
			s.add(f, f.line(m[0]), "web.debug-mode", finding.SeverityMedium, med, finding.CatWebConfig, "CWE-489", "Django DEBUG is True", "Tracebacks and settings are shown to users.", "Read DEBUG from the environment and default to False.")
		}
	}
}

// ---- Go

var (
	reGoCreds   = regexp.MustCompile(`\bAllowCredentials\s*:\s*true\b`)
	reGoAnyOrig = regexp.MustCompile(`\bAllowAllOrigins\s*:\s*true|AllowedOrigins\s*:\s*\[\]string\{\s*"\*"|AllowOrigins\s*:\s*\[\]string\{\s*"\*"|return\s+true`)
	reGoReflect = regexp.MustCompile(`Set\(\s*"Access-Control-Allow-Origin"\s*,\s*(origin|\w+\.Header\.Get\("Origin"\))\s*\)`)
	reGoPprof   = regexp.MustCompile(`_\s+"net/http/pprof"`)
	reGoDefMux  = regexp.MustCompile(`ListenAndServe(TLS)?\s*\([^\n]*\bnil\s*\)`)
)

func (s *scan) golang(f *file) {
	if m := reGoCreds.FindIndex(f.code); m != nil {
		if open := enclosing(f.code, m[0]); open >= 0 && reGoAnyOrig.MatchString(f.call(open)) {
			s.reflect(f, f.line(m[0]))
		}
	}
	if m := reGoReflect.FindIndex(f.text); m != nil && reACAC.Match([]byte(strings.ReplaceAll(string(f.text), `Set("`, `"`))) && !regexp.MustCompile(`(?i)allowed|whitelist|allowlist|switch\s+origin`).Match(f.text) {
		s.reflect(f, f.line(m[0]))
	}
	if m := reGoPprof.FindIndex(f.text); m != nil {
		dir := path.Dir(f.Rel)
		for i := range s.files {
			o := &s.files[i]
			if path.Ext(o.Rel) == ".go" && path.Dir(o.Rel) == dir && reGoDefMux.Match(o.text) {
				s.add(f, f.line(m[0]), "web.debug-endpoint", finding.SeverityHigh, med, finding.CatWebConfig, "CWE-489", "pprof served on the default mux", "Importing net/http/pprof registers /debug/pprof on the server started with a nil handler.", "Serve pprof on a private listener.")
				break
			}
		}
	}
}

// ---- route based rules

var (
	reVerify     = regexp.MustCompile(`(?i)constructEvent(Async)?\b|construct_event\b|\bwebhooks?\.verify\b|\bwh\.verify\b|new\s+Webhook\(|timingSafeEqual|compare_digest|hmac\.Equal|verify_?(webhook|signature|slack|github|stripe|header)\w*|verifySignature|isValidSignature|validate_?signature|ValidatePayload|ValidateSignature|webhook\.ConstructEvent|SignatureVerifier|verifyKey\b|createHmac[\s\S]{0,400}(===|!==)|hmac\.new[\s\S]{0,400}(==|!=)`)
	reUnsafeCmp  = regexp.MustCompile(`(?i)\b\w*(signature|hmac|digest)\w*(\([^()\n]*\))?\s*(===|!==|==|!=)\s*[\w$][\w.$\[\]'"]*`)
	reLocalImp   = regexp.MustCompile(`(?:from\s+|require\(\s*|import\s+)['"](\.{1,2}/[^'"]+)['"]|(?m)^\s*from\s+(\.?[\w.]+)\s+import`)
	reSigHeader  = regexp.MustCompile(`(?i)stripe-signature|x-hub-signature|x-slack-signature|svix-signature`)
	reDumpsEnv   = regexp.MustCompile(`(send|json|return|write|Fprint\w*|Encode)\b[^\n]*(process\.env\b([^.\[]|$)|os\.environ\b([^.\[]|$)|os\.Environ\(\))`)
	reDebugRoute = regexp.MustCompile(`(?i)^/(_?debug(/|$)|actuator/(env|heapdump)|debug/(pprof|vars))`)
)

// verifiedElsewhere reports whether a locally imported module verifies signatures.
func (s *scan) verifiedElsewhere(f *file) bool {
	for _, m := range reLocalImp.FindAllStringSubmatch(string(f.text), -1) {
		var cand []string
		if m[1] != "" {
			base := path.Join(path.Dir(f.Rel), m[1])
			cand = []string{base, base + ".ts", base + ".js", base + ".tsx", base + ".mjs", base + "/index.ts", base + "/index.js"}
		} else {
			mod := strings.ReplaceAll(strings.TrimPrefix(m[2], "."), ".", "/")
			cand = []string{path.Join(path.Dir(f.Rel), mod) + ".py", mod + ".py"}
		}
		for _, c := range cand {
			if o := s.byRel[c]; o != nil && reVerify.Match(o.text) {
				return true
			}
		}
	}
	return false
}

func (s *scan) body(e surface.Entry) string {
	var b strings.Builder
	for _, sp := range e.Spans {
		if f := s.byRel[sp.File]; f != nil {
			lines := strings.Split(string(f.text), "\n")
			if sp.Start >= 1 && sp.Start <= len(lines) {
				b.WriteString(strings.Join(lines[sp.Start-1:min(sp.End, len(lines))], "\n") + "\n")
			}
		}
	}
	return b.String()
}

func (s *scan) routes() {
	for _, e := range s.surf.Entries {
		f := s.byRel[e.File]
		if f == nil || len(e.Spans) == 0 {
			continue
		}
		body := s.body(e)
		method, _, _ := strings.Cut(e.Detail, " ")
		isHook := e.Kind == "webhook" && method != "GET" || reSigHeader.MatchString(body) || strings.Contains("/"+e.File, "webhook") && strings.Contains(e.Detail, "POST")
		// Outbound webhook management routes are authenticated API calls, not receivers.
		if isHook && !(e.Auth == "authenticated" && !reSigHeader.MatchString(body)) {
			if !reVerify.MatchString(body) && !reVerify.Match(f.text) && !s.verifiedElsewhere(f) {
				s.add(f, e.Line, "web.webhook-no-verify", finding.SeverityHigh, med, finding.CatWebConfig, "CWE-345", "Webhook handler does not verify the sender", "Anyone can post forged events to "+e.Detail+".", "Verify the provider signature over the raw body before acting.")
			}
			if m := reUnsafeCmp.FindString(body); m != "" && !strings.Contains(m, "null") && !strings.Contains(m, "undefined") && !strings.Contains(m, "None") && !strings.Contains(m, "nil") && !strings.Contains(m, "length") && !strings.Contains(m, "''") && !strings.Contains(m, `""`) {
				s.add(f, e.Line, "web.webhook-unsafe-compare", finding.SeverityLow, med, finding.CatWebConfig, "CWE-208", "Signature compared without constant time", strings.TrimSpace(m), "Use timingSafeEqual, compare_digest or hmac.Equal.")
			}
		}
		if e.Auth == "authenticated" {
			continue
		}
		dumps := reDumpsEnv.MatchString(body)
		switch {
		case dumps:
			s.add(f, e.Line, "web.env-dump-endpoint", finding.SeverityCritical, med, finding.CatWebConfig, "CWE-489", "Route returns the process environment", e.Detail+" sends every environment variable, including secrets, to the caller.", "Remove the route.")
		case reDebugRoute.MatchString(e.Path):
			s.add(f, e.Line, "web.debug-endpoint", finding.SeverityHigh, med, finding.CatWebConfig, "CWE-489", "Debug endpoint without authentication", e.Detail+" is registered without auth evidence.", "Disable in production or require authentication.")
		}
	}
}

// ---- env files and public variables

var (
	reEnvName   = regexp.MustCompile(`^\.env(\.(local|production|prod|development|staging))?$`)
	reEnvKV     = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)$`)
	reEnvSecret = regexp.MustCompile(`(?i)(secret|token|password|passwd|private_?key|api_?key|access_key|database_url|connection_string)`)
	reProvider  = regexp.MustCompile(`sk_live_[0-9A-Za-z]{10,}|rk_live_[0-9A-Za-z]{10,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[0-9A-Za-z]{30,}|github_pat_\w{40,}|\bsk-ant-[\w-]{20,}|\bsk-proj-[\w-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY|\bxox[baprs]-[0-9A-Za-z-]{10,}|(postgres(ql)?|mysql|mongodb(\+srv)?|redis)://[^:\s/]+:[^@\s]+@`)
	rePublicVar = regexp.MustCompile(`\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|TOKEN)[A-Z0-9_]*`)
)

func (s *scan) env(f *file) {
	if !reEnvName.MatchString(path.Base(f.Rel)) {
		return
	}
	first, provider := 0, false
	var names []string
	for i, l := range f.Lines {
		m := reEnvKV.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		v := strings.Trim(strings.TrimSpace(m[2]), `"'`)
		lv := strings.ToLower(v)
		if len(v) < 6 || strings.HasPrefix(v, "$") || strings.HasPrefix(v, "<") || strings.Contains(lv, "example") || strings.Contains(lv, "changeme") || strings.Contains(lv, "your") || strings.Contains(lv, "xxx") || strings.Contains(lv, "placeholder") || strings.HasPrefix(m[1], "NEXT_PUBLIC_") && !rePublicVar.MatchString(m[1]) {
			continue
		}
		p := reProvider.MatchString(v)
		if p || reEnvSecret.MatchString(m[1]) {
			provider = provider || p
			names = append(names, m[1])
			if first == 0 || p && !reProvider.MatchString(f.Snip(first)) {
				first = i + 1
			}
		}
	}
	if len(names) == 0 {
		return
	}
	sev := finding.SeverityHigh
	if provider {
		sev = finding.SeverityCritical
	}
	s.add(f, first, "web.env-committed", sev, high, finding.CatSecret, "CWE-538", "Environment file with secrets is not ignored by git", "Secret-like keys: "+strings.Join(names, ", "), "Remove it from the repository, rotate the values and add it to .gitignore.")
	// Never echo the value.
	s.out[len(s.out)-1].Snippet = names[0] + "=<redacted>"
}

func (s *scan) publicEnv(f *file) {
	ext := path.Ext(f.Rel)
	base := path.Base(f.Rel)
	switch {
	case ext == ".js" || ext == ".jsx" || ext == ".ts" || ext == ".tsx" || ext == ".mjs" || ext == ".vue" || ext == ".svelte" || ext == ".astro":
	case strings.HasPrefix(base, ".env"):
	default:
		return
	}
	reported := map[string]bool{}
	for i, l := range strings.Split(string(f.text), "\n") {
		name := rePublicVar.FindString(l)
		if name == "" || reported[name] || strings.Contains(name, "PUBLISHABLE") || strings.Contains(name, "ANON") || strings.Contains(name, "PUBLIC_KEY") || strings.Contains(name, "SITE_KEY") {
			continue
		}
		// Mapbox-style tokens are designed to ship to browsers.
		if strings.Contains(name, "TOKEN") && (strings.Contains(name, "MAPBOX") || strings.Contains(name, "ANALYTICS") || strings.Contains(name, "POSTHOG") || strings.Contains(name, "MIXPANEL")) {
			continue
		}
		reported[name] = true
		sev := finding.SeverityHigh
		if strings.Contains(name, "SERVICE_ROLE") {
			sev = finding.SeverityCritical
		}
		s.add(f, i+1, "web.public-env-secret", sev, high, finding.CatSecret, "CWE-200", "Secret exposed to the browser: "+name, "Variables with a public prefix are bundled into client code.", "Drop the public prefix and use it server side only.")
		if strings.HasPrefix(base, ".env") {
			s.out[len(s.out)-1].Snippet = name + "=<redacted>"
		}
	}
}

var reUseClient = regexp.MustCompile(`\A\s*['"]use client['"]`)

func (s *scan) serviceRole(f *file) {
	if !reUseClient.Match(f.text) {
		return
	}
	if i := strings.Index(string(f.text), "SERVICE_ROLE"); i >= 0 {
		s.add(f, f.line(i), "web.supabase-service-role-client", finding.SeverityCritical, high, finding.CatWebConfig, "CWE-522", "service_role key used in client code", "The key bypasses row level security.", "Use it only on the server.")
	}
}

// ---- GraphQL, Firebase, Supabase, Next.js

var (
	reIntrospect = regexp.MustCompile(`\b(introspection|playground)\s*:\s*true\b`)
	reFireAll    = regexp.MustCompile(`allow\s+([\w\s,]+):\s*if\s+true\s*;`)
	reRTDB       = regexp.MustCompile(`"\.(read|write)"\s*:\s*("true"|true)`)
	reCreate     = regexp.MustCompile(`(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?("?\w+"?\.)?("?\w+"?)`)
	reRLS        = regexp.MustCompile(`(?i)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?("?\w+"?\.)?("?\w+"?)\s+enable\s+row\s+level\s+security`)
	reSQLComment = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/`)
)

func (s *scan) graphql(f *file) {
	if m := reIntrospect.FindIndex(f.code); m != nil && strings.Contains(strings.ToLower(string(f.text)), "graphql") || m != nil && strings.Contains(string(f.text), "ApolloServer") {
		s.add(f, f.line(m[0]), "web.graphql-introspection", finding.SeverityLow, med, finding.CatWebConfig, "CWE-200", "GraphQL introspection explicitly enabled", "The whole schema is public.", "Disable in production.")
	}
}

func (s *scan) firebase(f *file) {
	text := string(f.Content)
	if path.Ext(f.Rel) == ".rules" && strings.Contains(text, "service ") {
		clean := regexp.MustCompile(`//[^\n]*`).ReplaceAllStringFunc(text, func(c string) string { return strings.Repeat(" ", len(c)) })
		for _, m := range reFireAll.FindAllStringSubmatchIndex(clean, -1) {
			ops := clean[m[2]:m[3]]
			sev := finding.SeverityMedium
			if strings.Contains(ops, "write") || strings.Contains(ops, "create") || strings.Contains(ops, "update") || strings.Contains(ops, "delete") {
				sev = finding.SeverityHigh
			}
			s.add(f, cfgparse.LineOf([]byte(clean), m[0]), "web.firebase-open-rules", sev, high, finding.CatWebConfig, "CWE-284", "Firebase rules allow anyone to "+strings.TrimSpace(ops), "allow ... if true", "Require request.auth and ownership checks.")
		}
	}
	if strings.HasSuffix(f.Rel, "database.rules.json") {
		for _, m := range reRTDB.FindAllStringSubmatchIndex(text, -1) {
			sev := finding.SeverityMedium
			if text[m[2]:m[3]] == "write" {
				sev = finding.SeverityHigh
			}
			s.add(f, cfgparse.LineOf(f.Content, m[0]), "web.firebase-open-rules", sev, high, finding.CatWebConfig, "CWE-284", "Realtime Database is public", "Public ."+text[m[2]:m[3]]+" rule.", "Require auth.")
		}
	}
}

func (s *scan) supabaseRLS() {
	enabled := map[string]bool{}
	type table struct {
		f    *file
		line int
		name string
	}
	var tables []table
	for i := range s.files {
		f := &s.files[i]
		if path.Ext(f.Rel) != ".sql" || !strings.Contains("/"+f.Rel, "/supabase/") {
			continue
		}
		sql := reSQLComment.ReplaceAllStringFunc(string(f.Content), func(c string) string {
			return strings.Repeat("\n", strings.Count(c, "\n"))
		})
		norm := func(n string) string { return strings.ToLower(strings.Trim(n, `".`)) }
		for _, m := range reRLS.FindAllStringSubmatch(sql, -1) {
			enabled[norm(m[2])] = true
		}
		for _, m := range reCreate.FindAllStringSubmatchIndex(sql, -1) {
			if m[2] >= 0 && norm(sql[m[2]:m[3]]) != "public" {
				continue
			}
			tables = append(tables, table{f, cfgparse.LineOf([]byte(sql), m[0]), norm(sql[m[4]:m[5]])})
		}
	}
	for _, t := range tables {
		if !enabled[t.name] {
			s.add(t.f, t.line, "web.supabase-rls-missing", finding.SeverityHigh, med, finding.CatWebConfig, "CWE-284", "Table without row level security: "+t.name, "Anyone holding the public anon key can read or write it.", "ALTER TABLE ... ENABLE ROW LEVEL SECURITY and add policies.")
		}
	}
}

// vulnerableNext reports versions affected by CVE-2025-29927.
func vulnerableNext(v string) bool {
	p := strings.SplitN(v, ".", 3)
	if len(p) != 3 {
		return false
	}
	maj, e1 := strconv.Atoi(p[0])
	mnr, e2 := strconv.Atoi(p[1])
	patch, _, _ := strings.Cut(p[2], "-")
	pat, e3 := strconv.Atoi(patch)
	if e1 != nil || e2 != nil || e3 != nil {
		return false
	}
	less := func(a, b int) bool { return mnr < a || mnr == a && pat < b }
	switch maj {
	case 11:
		return mnr > 1 || mnr == 1 && pat >= 4
	case 12:
		return less(3, 5)
	case 13:
		return less(5, 9)
	case 14:
		return less(2, 25)
	case 15:
		return less(2, 3)
	}
	return false
}

func (s *scan) nextjs() {
	for i := range s.files {
		pkg := &s.files[i]
		if path.Base(pkg.Rel) != "package.json" {
			continue
		}
		var m struct{ Dependencies map[string]string }
		if json.Unmarshal(pkg.Content, &m) != nil || m.Dependencies["next"] == "" {
			continue
		}
		dir := path.Dir(pkg.Rel)
		version := ""
		// Prefer the locked version; a range such as ^14.0.0 may already resolve to a fix.
		if lock := s.byRel[path.Join(dir, "package-lock.json")]; lock != nil {
			var l struct {
				Packages map[string]struct{ Version string }
			}
			if json.Unmarshal(lock.Content, &l) == nil {
				version = l.Packages["node_modules/next"].Version
			}
		}
		if version == "" {
			if d := m.Dependencies["next"]; d != "" && d[0] >= '0' && d[0] <= '9' {
				version = d
			}
		}
		if !vulnerableNext(version) {
			continue
		}
		for _, name := range []string{"middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js"} {
			f := s.byRel[path.Join(dir, name)]
			if f != nil && regexp.MustCompile(`(?i)(auth|session|token)`).Match(f.text) {
				s.add(f, 1, "web.nextjs-middleware-auth-only", finding.SeverityHigh, med, finding.CatWebConfig, "CWE-285", "Auth in middleware on a Next.js version with a bypass (CVE-2025-29927)", "next "+version+" lets x-middleware-subrequest skip middleware.", "Upgrade Next.js and enforce auth in handlers too.")
			}
		}
	}
}
