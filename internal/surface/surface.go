// Package surface maps entry points, route authentication and deployment exposure.
package surface

import (
	"bytes"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
)

// Span is a line range belonging to a route handler.
type Span struct {
	File  string `json:"file"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// Entry is one discovered attack-surface item.
type Entry struct {
	Kind   string `json:"kind"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Detail string `json:"detail"`
	Auth   string `json:"auth"` // authenticated, unauthenticated, unknown
	Public bool   `json:"public"`
	// Path is the route path, Spans the handler body plus same-file helpers it calls.
	Path  string `json:"path,omitempty"`
	Spans []Span `json:"handler,omitempty"`
	// Mutates is set when the handler writes data or runs commands.
	Mutates bool `json:"mutates,omitempty"`
}

// Contains reports whether file:line is inside the handler.
func (e Entry) Contains(file string, line int) bool {
	file = filepath.ToSlash(file)
	for _, s := range e.Spans {
		if s.File == file && line >= s.Start && line <= s.End {
			return true
		}
	}
	return false
}

// Report is the attack surface of a scan.
type Report struct {
	Entries    []Entry  `json:"entries"`
	Unauth     []Entry  `json:"unauthenticated"`
	Binds      []Entry  `json:"binds"` // evidenced deployment/bind signals
	Uploads    []Entry  `json:"uploads"`
	Webhooks   []Entry  `json:"webhooks"`
	Datastores []Entry  `json:"datastores"`
	Secrets    []string `json:"sensitive_env"`

	Projects cfgparse.Projects `json:"-"`
}

// Service is the deployable unit a file belongs to: the nearest nested
// manifest, otherwise the top-level directory, otherwise the repo root.
func (r Report) Service(file string) string {
	file = filepath.ToSlash(file)
	p := r.Projects.Of(file)
	if p != "." && p != "" {
		return p
	}
	if i := strings.IndexByte(file, '/'); i >= 0 {
		return file[:i]
	}
	return "."
}

// Exposure returns the deployment signal for the service containing file.
func (r Report) Exposure(file string) (Entry, bool) {
	s := r.Service(file)
	for _, b := range r.Binds {
		if r.Service(b.File) == s {
			return b, true
		}
	}
	return Entry{}, false
}

// Input is a scanned file.
type Input struct {
	Rel   string
	Lines []string
}

var (
	reJSRoute  = regexp.MustCompile(`\b(app|router|server|fastify|hono|api|r|e)\.(get|post|put|patch|delete|all)\s*(\()\s*['"\x60](/[^'"\x60]*)['"\x60]`)
	reGoRoute  = regexp.MustCompile(`\b(\w+)\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\s*(\()\s*"((?:[A-Z]+ )?/[^"]*)"`)
	rePyRoute  = regexp.MustCompile(`(?m)^[ \t]*@(\w+)\.(route|get|post|put|delete|patch|websocket)\s*(\()\s*['"]([^'"]*)['"]`)
	reNext     = regexp.MustCompile(`(?m)^export\s+(?:async\s+)?(?:function\s+|const\s+)(GET|POST|PUT|PATCH|DELETE)\b`)
	reNextPage = regexp.MustCompile(`(?m)^export\s+default\s+(?:async\s+)?function\b`)

	// An identifier that names authentication or authorization middleware.
	authWord   = `(?:[\w.]*(?:[Aa]uth(?:[A-Z_]\w*|enticate\w*|orize\w*)?|require[A-Z_]\w*|protect\w*|[Gg]uard\w*|verify(?:Token|JWT|Jwt|Session|User|_token|_jwt)\w*|isLoggedIn|ensureLoggedIn|passport\.authenticate|jwt\w*|login_required|IsAuthenticated|ensureAdmin|isAdmin))`
	reAuthArg  = regexp.MustCompile(`(?:^|[,\[(\s])` + authWord + `\s*(?:[,\])(]|$)`)
	reAuthBody = regexp.MustCompile(`(?i)\b(getServerSession|auth\(\)|getSession|currentUser\(|verifyToken|jwt\.verify|verifyIdToken|requireAuth|requireUser|getToken\(|headers\.authorization|Header\.Get\("Authorization"\)|current_user|is_authenticated|getUser\(\))`)
	reUseAuth  = regexp.MustCompile(`\b(\w+)\.(?:use|Use|before_request|addHook)\s*\(`)
	rePyDep    = regexp.MustCompile(`(?i)(Depends|Security)\(\s*[\w.]*(auth|user|token|login|admin|session|api_?key|verify)`)
	rePyDeco   = regexp.MustCompile(`(?i)@[\w.]*(login_required|auth\w*|jwt_required|token_required|requires_\w+|permission_required|admin_required)\b`)
	rePyRouter = regexp.MustCompile(`(?s)(\w+)\s*=\s*(?:FastAPI|APIRouter)(\()`)
	reImportJS = regexp.MustCompile(`(?:import\s+(\w+)\s+from\s+|(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*)['"](\.{1,2}/[^'"]+)['"]`)

	reNodeListen = regexp.MustCompile(`\b(?:app|server|httpServer|fastify)\.listen\s*(\()`)
	reLoopback   = regexp.MustCompile(`127\.0\.0\.1|localhost|\[::1\]|['"]::1['"]`)
	reHostAll    = regexp.MustCompile(`(?i)(\bhost(name)?["']?\s*[:=]\s*["'](0\.0\.0\.0|::)["']|--(host|bind)[= ]["']?0\.0\.0\.0|["']--(host|bind)["']\s*,\s*["']0\.0\.0\.0|\b(listen|bind|serve|run)\w*\s*\(.*["']0\.0\.0\.0|["']0\.0\.0\.0:\d+["']|(^|\s)-b\s+0\.0\.0\.0)`)
	reGoListen   = regexp.MustCompile(`\b(?:ListenAndServe(?:TLS)?|Listen|Run|Start)\s*\(\s*(?:"tcp",\s*)?"(?:0\.0\.0\.0)?:\d+"`)
	reGoServe    = regexp.MustCompile(`\bListenAndServe(?:TLS)?\s*\(\s*([A-Za-z_][\w.]*)\s*,|\bAddr\s*:\s*":\d+"`)

	reUpload  = regexp.MustCompile(`\b(multer|multipart|UploadFile|formFile|FormFile|SaveUploadedFile)\b`)
	reDB      = regexp.MustCompile(`\b(sql\.Open|mongoose\.connect|createPool|psycopg2?\.connect|sqlite3\.connect|MongoClient)\b`)
	reEnv     = regexp.MustCompile(`\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\b`)
	reMutates = regexp.MustCompile(`(?i)(\.(save|update\w*|insert\w*|create\w*|delete\w*|upsert|fulfill\w*|grant\w*|add|commit|exec\w*)\s*\(|\b(INSERT INTO|UPDATE \w+ SET|DELETE FROM)\b|\bfulfill\w*\()`)
	reCLI     = regexp.MustCompile(`\b(flag\.Parse|os\.Args|argparse|process\.argv|cobra\.Command)\b`)
	reCall    = regexp.MustCompile(`(?:^|[^.\w])([A-Za-z_]\w*)\s*\(`)
	reIdent   = regexp.MustCompile(`^\s*,\s*(?:\w+\.)?([A-Za-z_]\w*)\s*\)`)
)

var platformFiles = map[string]bool{
	"vercel.json": true, "netlify.toml": true, "fly.toml": true, "render.yaml": true,
	"Procfile": true, "wrangler.toml": true, "railway.json": true,
}

type src struct {
	rel  string
	text []byte // comments and docstrings blanked
	code []byte // strings blanked too, for bracket matching

	lines     []string // text split into lines
	codeLines []string
	funcs     map[string]Span // lazily built function index
}

var reFuncDef = regexp.MustCompile(`(?m)(?:\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=\n]+)?=>|^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)\s*\()`)

func newSrc(rel string, raw []byte) *src {
	s := &src{rel: rel, text: cfgparse.StripComments(rel, raw), code: cfgparse.CodeOnly(rel, raw)}
	s.lines = strings.Split(string(s.text), "\n")
	s.codeLines = strings.Split(string(s.code), "\n")
	return s
}

func (s *src) lineRange(a, b int) string {
	if a < 1 || a > len(s.lines) {
		return ""
	}
	return strings.Join(s.lines[a-1:max(a-1, min(b, len(s.lines)))], "\n")
}

// MapFiles discovers entry points and exposure signals.
func MapFiles(files []Input) Report {
	files = append([]Input(nil), files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	rels := make([]string, len(files))
	for i, f := range files {
		rels[i] = filepath.ToSlash(f.Rel)
	}
	rep := Report{Projects: cfgparse.NewProjects(rels)}
	var srcs []*src
	for i, f := range files {
		rel := rels[i]
		if cfgparse.NonProduction(rel) {
			continue
		}
		raw := []byte(strings.Join(f.Lines, "\n"))
		srcs = append(srcs, newSrc(rel, raw))
	}
	mounted := authMounts(srcs)
	middleware := map[string]nextMW{} // projects with a Next.js middleware that checks auth
	for _, s := range srcs {
		if b := path.Base(s.rel); b == "middleware.ts" || b == "middleware.js" {
			if mw, ok := parseNextMiddleware(s); ok {
				middleware[rep.Projects.Of(s.rel)] = mw
			}
		}
	}
	for _, s := range srcs {
		rep.signals(s)
		if !cfgparse.IsSource(s.rel) {
			continue
		}
		switch path.Ext(s.rel) {
		case ".py":
			rep.pyRoutes(s)
		case ".go":
			rep.goRoutes(s, srcs)
		default:
			rep.jsRoutes(s, mounted, middleware[rep.Projects.Of(s.rel)])
		}
	}
	byRel := map[string]*src{}
	for _, s := range srcs {
		byRel[s.rel] = s
	}
	for i := range rep.Entries {
		e := &rep.Entries[i]
		if e.Spans == nil {
			continue
		}
		for _, sp := range e.Spans {
			if s := byRel[sp.File]; s != nil && reMutates.MatchString(s.lineRange(sp.Start, sp.End)) {
				e.Mutates = true
			}
		}
		_, exposed := rep.Exposure(e.File)
		e.Public = exposed && e.Auth != "authenticated"
		if e.Auth == "unauthenticated" {
			rep.Unauth = append(rep.Unauth, *e)
		}
		if e.Kind == "webhook" {
			rep.Webhooks = append(rep.Webhooks, *e)
		}
	}
	rep.Secrets = uniq(rep.Secrets)
	return rep
}

func (rep *Report) add(e Entry) { rep.Entries = append(rep.Entries, e) }

func (rep *Report) bind(rel string, line int, detail string) {
	e := Entry{Kind: "bind", File: rel, Line: line, Detail: detail, Auth: "unknown", Public: true}
	rep.add(e)
	rep.Binds = append(rep.Binds, e)
}

func (rep *Report) signals(s *src) {
	base := path.Base(s.rel)
	ext := path.Ext(s.rel)
	isCode := cfgparse.IsSource(s.rel)
	if platformFiles[base] {
		rep.bind(s.rel, 1, "platform deployment config "+base)
	}
	runner := base == "package.json" || base == "Procfile" || strings.HasPrefix(base, "Dockerfile") || ext == ".sh"
	if !isCode && !runner {
		return
	}
	for i, line := range strings.Split(string(s.text), "\n") {
		n := i + 1
		switch {
		case reLoopback.MatchString(line):
		case reHostAll.MatchString(line):
			rep.bind(s.rel, n, "binds all interfaces")
		case ext == ".go" && (reGoListen.MatchString(line) || reGoServe.MatchString(line)):
			rep.bind(s.rel, n, "HTTP server listens on all interfaces")
		}
		if !isCode {
			continue
		}
		if reUpload.MatchString(line) {
			e := Entry{Kind: "upload", File: s.rel, Line: n, Detail: strings.TrimSpace(line)}
			rep.Uploads = append(rep.Uploads, e)
			rep.add(e)
		}
		if reDB.MatchString(line) {
			rep.Datastores = append(rep.Datastores, Entry{Kind: "datastore", File: s.rel, Line: n, Detail: strings.TrimSpace(line)})
		}
		if reCLI.MatchString(line) {
			rep.add(Entry{Kind: "cli", File: s.rel, Line: n, Detail: "CLI or process argument entry"})
		}
		if m := reEnv.FindStringSubmatch(line); m != nil {
			rep.Secrets = append(rep.Secrets, m[1])
		}
	}
	if ext != ".go" && ext != ".py" && isCode {
		// Node listens on every interface when no host is passed.
		for _, m := range reNodeListen.FindAllSubmatchIndex(s.code, -1) {
			args := string(s.text[m[2] : cfgparse.Match(s.code, m[2])+1])
			first, _, _ := strings.Cut(args, "\n")
			if !reLoopback.MatchString(first) && !strings.Contains(strings.ToLower(first), "host") && !reHostAll.MatchString(first) {
				rep.bind(s.rel, cfgparse.LineOf(s.text, m[0]), "Node server listens on all interfaces")
			}
		}
	}
}

// authMounts finds routers that another file mounts behind auth middleware.
func authMounts(srcs []*src) map[string]bool {
	out := map[string]bool{}
	reMount := regexp.MustCompile(`\.use\s*\(([^;\n]*)\)`)
	for _, s := range srcs {
		if !cfgparse.IsSource(s.rel) {
			continue
		}
		text := string(s.text)
		imports := map[string]string{}
		for _, m := range reImportJS.FindAllStringSubmatch(text, -1) {
			name := m[1] + m[2]
			imports[name] = stripExt(path.Join(path.Dir(s.rel), m[3]))
		}
		for _, m := range reMount.FindAllStringSubmatch(text, -1) {
			if !reAuthArg.MatchString(m[1]) {
				continue
			}
			parts := strings.Split(m[1], ",")
			if target, ok := imports[strings.Trim(parts[len(parts)-1], " )")]; ok {
				out[target] = true
			}
		}
	}
	return out
}

func stripExt(p string) string {
	switch path.Ext(p) {
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		return strings.TrimSuffix(p, path.Ext(p))
	}
	return p
}

// guards returns, per receiver variable, the first line after which auth middleware applies.
func guards(s *src) map[string]int {
	out := map[string]int{}
	for _, m := range reUseAuth.FindAllSubmatchIndex(s.code, -1) {
		open := m[1] - 1
		args := string(s.text[open+1 : max(open+1, cfgparse.Match(s.code, open))])
		recv := string(s.code[m[2]:m[3]])
		// A path-scoped app.use('/admin', auth) does not guard everything.
		if t := strings.TrimSpace(args); strings.HasPrefix(t, "'") || strings.HasPrefix(t, "\"") {
			continue
		}
		if reAuthArg.MatchString(args) || (strings.Contains(string(s.code[m[0]:m[1]]), "before_request") && reAuthBody.MatchString(args)) {
			if _, ok := out[recv]; !ok {
				out[recv] = cfgparse.LineOf(s.text, m[0])
			}
		}
	}
	return out
}

func kindFor(p string) string {
	l := strings.ToLower(p)
	switch {
	case strings.Contains(l, "webhook"):
		return "webhook"
	case strings.Contains(l, "debug") || strings.Contains(l, "actuator"):
		return "debug"
	case strings.Contains(l, "admin"):
		return "admin"
	case strings.HasSuffix(l, "/metrics"):
		return "metrics"
	case strings.Contains(l, "graphql"):
		return "graphql"
	}
	return "http"
}

// spans returns [start,end] plus same-file functions called from that range.
func spans(s *src, start, end int) []Span {
	out := []Span{{s.rel, start, end}}
	lines := s.codeLines
	if start < 1 || start > len(lines) {
		return out
	}
	body := strings.Join(lines[start-1:min(end, len(lines))], "\n")
	seen := map[string]bool{}
	for _, m := range reCall.FindAllStringSubmatch(body, -1) {
		name := m[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		if sp, ok := findFunc(s, name); ok && (sp.Start < start || sp.Start > end) {
			out = append(out, sp)
		}
	}
	return out
}

func findFunc(s *src, name string) (Span, bool) {
	if s.funcs == nil {
		s.funcs = map[string]Span{}
		py := path.Ext(s.rel) == ".py"
		line, last := 1, 0
		for _, m := range reFuncDef.FindAllSubmatchIndex(s.code, -1) {
			n := ""
			for g := 2; g+1 < len(m); g += 2 {
				if m[g] >= 0 {
					n = string(s.code[m[g]:m[g+1]])
				}
			}
			if _, ok := s.funcs[n]; ok {
				continue
			}
			line += bytes.Count(s.code[last:m[0]], []byte{'\n'})
			last = m[0]
			if py {
				s.funcs[n] = Span{s.rel, line, pyBlockEnd(s, line)}
				continue
			}
			open := m[1]
			if s.code[open-1] == '(' {
				open = cfgparse.Match(s.code, open-1) + 1
			}
			for open < len(s.code) && s.code[open] != '{' && s.code[open] != ';' {
				if s.code[open] == '(' {
					open = cfgparse.Match(s.code, open)
				}
				open++
			}
			if open < len(s.code) && s.code[open] == '{' {
				s.funcs[n] = Span{s.rel, line, cfgparse.LineOf(s.code, cfgparse.Match(s.code, open))}
			}
		}
	}
	sp, ok := s.funcs[name]
	return sp, ok
}

func indent(l string) int { return len(l) - len(strings.TrimLeft(l, " \t")) }

// pyBlockEnd returns the last line of the def starting at line start.
func pyBlockEnd(s *src, start int) int {
	code, text := s.codeLines, s.lines
	base := indent(code[start-1])
	depth, end, header := 0, start, true
	for i := start - 1; i < len(code); i++ {
		if !header && strings.TrimSpace(text[i]) != "" && depth == 0 && indent(text[i]) <= base {
			break
		}
		depth += strings.Count(code[i], "(") + strings.Count(code[i], "[") + strings.Count(code[i], "{")
		depth -= strings.Count(code[i], ")") + strings.Count(code[i], "]") + strings.Count(code[i], "}")
		if header && depth <= 0 && strings.Contains(code[i], ":") {
			header = false
		}
		if strings.TrimSpace(text[i]) != "" {
			end = i + 1
		}
	}
	return end
}

func (rep *Report) jsRoutes(s *src, mounted map[string]bool, middleware nextMW) {
	g := guards(s)
	for _, m := range reJSRoute.FindAllSubmatchIndex(s.text, -1) {
		if s.code[m[0]] == ' ' { // inside a string
			continue
		}
		recv, method, p := string(s.text[m[2]:m[3]]), string(s.text[m[4]:m[5]]), string(s.text[m[8]:m[9]])
		open := m[6]
		end := cfgparse.Match(s.code, open)
		start, last := cfgparse.LineOf(s.text, m[0]), cfgparse.LineOf(s.text, end)
		// Middleware arguments sit between the path and the handler.
		args := string(s.text[min(m[9]+1, end):end])
		if i := strings.Index(args, "=>"); i >= 0 {
			args = args[:i]
		} else if i := strings.Index(args, "function"); i >= 0 {
			args = args[:i]
		}
		e := Entry{Kind: kindFor(p), File: s.rel, Line: start, Detail: strings.ToUpper(method) + " " + p, Path: p, Auth: "unauthenticated", Spans: spans(s, start, last)}
		if ident := reIdent.FindStringSubmatch(string(s.text[min(m[9]+1, end) : end+1])); ident != nil {
			if sp, ok := findFunc(s, ident[1]); ok {
				e.Spans = append(e.Spans, spans(s, sp.Start, sp.End)...)
			}
		}
		body := ""
		for _, sp := range e.Spans {
			body += s.lineRange(sp.Start, sp.End) + "\n"
		}
		gl, guarded := g[recv]
		switch {
		case reAuthArg.MatchString(args), guarded && gl <= start, mounted[stripExt(s.rel)], reAuthBody.MatchString(body):
			e.Auth = "authenticated"
		}
		rep.add(e)
	}
	// Next.js route handlers and legacy API pages.
	isApp := strings.Contains("/"+s.rel, "/app/") && strings.HasPrefix(path.Base(s.rel), "route.")
	isPages := strings.Contains("/"+s.rel, "/pages/api/")
	if !isApp && !isPages {
		return
	}
	re := reNext
	if isPages {
		re = reNextPage
	}
	for _, m := range re.FindAllSubmatchIndex(s.code, -1) {
		start := cfgparse.LineOf(s.code, m[0])
		end := cfgparse.LineOf(s.code, len(s.code))
		if i := strings.Index(string(s.code[m[1]:]), "\nexport "); i >= 0 {
			end = cfgparse.LineOf(s.code, m[1]+i)
		}
		method := "ANY"
		if len(m) > 3 {
			method = string(s.code[m[2]:m[3]])
		}
		p := "/" + s.rel
		e := Entry{Kind: kindFor(p), File: s.rel, Line: start, Detail: "Next.js " + method + " " + s.rel, Path: p, Auth: "unauthenticated", Spans: spans(s, start, end)}
		if reAuthBody.MatchString(s.lineRange(start, end)) {
			e.Auth = "authenticated"
		} else if middleware.auth {
			switch middleware.covers(nextRoutePath(s.rel)) {
			case mwCovered:
				e.Auth = "unknown"
			case mwExcluded:
				e.Auth = "unauthenticated"
			default:
				e.Auth = "unknown"
			}
		}
		rep.add(e)
	}
}

func (rep *Report) pyRoutes(s *src) {
	g := guards(s)
	routers := map[string]bool{}
	for _, m := range rePyRouter.FindAllSubmatchIndex(s.code, -1) {
		args := string(s.text[m[4] : cfgparse.Match(s.code, m[4])+1])
		if strings.Contains(args, "dependencies") && rePyDep.MatchString(args) {
			routers[string(s.code[m[2]:m[3]])] = true
		}
	}
	lines := s.lines
	for _, m := range rePyRoute.FindAllSubmatchIndex(s.text, -1) {
		recv, method, p := string(s.text[m[2]:m[3]]), string(s.text[m[4]:m[5]]), string(s.text[m[8]:m[9]])
		start := cfgparse.LineOf(s.text, m[2])
		// Walk up and down the decorator stack to the def.
		first := start
		for first > 1 && strings.HasPrefix(strings.TrimSpace(lines[first-2]), "@") {
			first--
		}
		def := cfgparse.LineOf(s.text, cfgparse.Match(s.code, m[6]))
		for def < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[def-1]), "def ") && !strings.HasPrefix(strings.TrimSpace(lines[def-1]), "async def ") {
			def++
		}
		end := pyBlockEnd(s, def)
		header := s.lineRange(first, def)
		for i := def; i < end && !strings.HasSuffix(strings.TrimSpace(lines[i-1]), ":"); i++ {
			header += "\n" + lines[i]
		}
		e := Entry{Kind: kindFor(p), File: s.rel, Line: start, Detail: strings.ToUpper(method) + " " + p, Path: p, Auth: "unauthenticated", Spans: spans(s, start, end)}
		gl, guarded := g[recv]
		if rePyDeco.MatchString(header) || rePyDep.MatchString(header) || routers[recv] || (guarded && gl <= start) || reAuthBody.MatchString(s.lineRange(def, end)) {
			e.Auth = "authenticated"
		}
		rep.add(e)
	}
}

func (rep *Report) goRoutes(s *src, all []*src) {
	g := guards(s)
	for _, m := range reGoRoute.FindAllSubmatchIndex(s.text, -1) {
		if s.code[m[0]] == ' ' {
			continue
		}
		recv, p := string(s.text[m[2]:m[3]]), string(s.text[m[8]:m[9]])
		if i := strings.Index(p, " "); i >= 0 {
			p = p[i+1:]
		}
		open := m[6]
		end := cfgparse.Match(s.code, open)
		start, last := cfgparse.LineOf(s.text, m[0]), cfgparse.LineOf(s.text, end)
		args := string(s.text[min(m[9]+1, end):end])
		if i := strings.Index(args, "func("); i >= 0 {
			args = args[:i]
		}
		e := Entry{Kind: kindFor(p), File: s.rel, Line: start, Detail: p, Path: p, Auth: "unauthenticated", Spans: spans(s, start, last)}
		// Named handler, possibly declared in a sibling file.
		if ident := reIdent.FindStringSubmatch(string(s.text[min(m[9]+1, end) : end+1])); ident != nil {
			for _, o := range all {
				if path.Dir(o.rel) != path.Dir(s.rel) || path.Ext(o.rel) != ".go" {
					continue
				}
				if sp, ok := findFunc(o, ident[1]); ok {
					e.Spans = append(e.Spans, spans(o, sp.Start, sp.End)...)
					if reAuthBody.MatchString(o.lineRange(sp.Start, sp.End)) {
						e.Auth = "authenticated"
					}
					break
				}
			}
		}
		gl, guarded := g[recv]
		if reAuthArg.MatchString(args) || (guarded && gl <= start) || reAuthBody.MatchString(s.lineRange(start, last)) {
			e.Auth = "authenticated"
		}
		rep.add(e)
	}
}

// Hotspot reports whether a finding sits in an unauthenticated handler or a binding file.
func Hotspot(rep Report, file string, line int) bool {
	file = filepath.ToSlash(file)
	for _, e := range rep.Unauth {
		if e.Public && e.Contains(file, line) {
			return true
		}
	}
	for _, e := range rep.Binds {
		if e.File == file {
			return true
		}
	}
	return false
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
