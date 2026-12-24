package webcfg

import (
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/surface"
)

func run(files map[string]string) map[string]finding.Finding {
	var fs []cfgparse.File
	var in []surface.Input
	for rel, src := range files {
		f := cfgparse.NewFile(rel, src)
		fs = append(fs, f)
		in = append(in, surface.Input{Rel: rel, Lines: f.Lines})
	}
	got := map[string]finding.Finding{}
	for _, f := range Analyze(fs, surface.MapFiles(in)) {
		got[f.RuleID] = f
	}
	return got
}

func TestPositives(t *testing.T) {
	cases := []struct {
		rule string
		file string
		src  string
	}{
		{"web.cors-reflect-credentials", "a.ts", "app.use(cors({ origin: true, credentials: true }));"},
		{"web.cors-reflect-credentials", "a.py", "app.add_middleware(CORSMiddleware, allow_origins=[\"*\"], allow_credentials=True)"},
		{"web.cors-reflect-credentials", "a.go", "var c = cors.Config{AllowAllOrigins: true, AllowCredentials: true}"},
		{"web.cors-wildcard-credentials", "a.js", "const o = { origin: '*', credentials: true };"},
		{"web.cors-wildcard", "a.js", "app.use(cors({ origin: '*' }));"},
		{"web.cookie-missing-httponly", "a.js", "res.cookie('session', t, { httpOnly: false, secure: false })"},
		{"web.cookie-missing-secure", "a.py", "resp.set_cookie('session_id', v, httponly=True)"},
		{"web.cookie-samesite-none-insecure", "a.js", "res.cookie('token', t, { httpOnly: true, sameSite: 'none' })"},
		{"web.webhook-no-verify", "a.js", "app.post('/webhook/stripe', (req, res) => { handle(req.body) });"},
		{"web.webhook-no-verify", "a.py", "@app.post('/webhooks/github')\ndef hook(body: dict):\n    deploy(body)\n"},
		{"web.env-dump-endpoint", "a.js", "app.get('/admin/debug', (req, res) => res.json(process.env));"},
		{"web.debug-endpoint", "a.py", "@app.get(\"/debug/pprof\")\ndef pprof(): return {}\n"},
		{"web.debug-endpoint", "main.go", "import _ \"net/http/pprof\"\nfunc main(){ http.ListenAndServe(\":6060\", nil) }"},
		{"web.debug-mode", "app.py", "app.run(host='0.0.0.0', debug=True)"},
		{"web.env-committed", ".env", "STRIPE_SECRET_KEY=sk_live_51H8abcdefghijklmnop"},
		{"web.public-env-secret", "c.ts", "const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"},
		{"web.firebase-open-rules", "firestore.rules", "service cloud.firestore {\n match /x/{d} {\n allow read, write: if true;\n }\n}"},
		{"web.supabase-rls-missing", "supabase/migrations/1.sql", "create table public.profiles (id int);"},
		{"web.graphql-introspection", "s.js", "new ApolloServer({ introspection: true })"},
	}
	for _, c := range cases {
		got := run(map[string]string{c.file: c.src})
		f, ok := got[c.rule]
		if !ok {
			t.Errorf("%s not found for %q: %v", c.rule, c.src, got)
			continue
		}
		if c.rule == "web.env-committed" && (f.Severity != finding.SeverityCritical || strings.Contains(f.Snippet, "sk_live")) {
			t.Errorf("env finding %s %q", f.Severity, f.Snippet)
		}
	}
}

func TestNegatives(t *testing.T) {
	cases := []map[string]string{
		{"a.js": "res.cookie('theme', v)"},
		{"a.js": "res.cookie('session', t, { httpOnly: true, secure: true, sameSite: 'lax' })"},
		{"a.js": "app.post('/webhook/stripe', (req, res) => { stripe.webhooks.constructEvent(req.body, sig, secret) });"},
		{"a.js": "import { check } from './verify';\napp.post('/webhook/x', (req, res) => { check(req) });", "verify.js": "export const check = r => crypto.timingSafeEqual(a, b)"},
		{"a.js": "// app.use(cors({ origin: true, credentials: true }));"},
		{"a.js": "app.use(cors({ origin: (o, cb) => allowed.includes(o) ? cb(null, true) : cb(null, false), credentials: true }))"},
		{"a.py": "\"\"\"\nUse app.run(debug=True) locally.\n\"\"\"\n"},
		{".env.example": "STRIPE_SECRET_KEY=sk_live_your_key_here"},
		{"c.ts": "const k = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY"},
		{"supabase/migrations/1.sql": "create table public.p (id int);\nalter table public.p enable row level security;"},
		{"tests/a.js": "app.use(cors({ origin: true, credentials: true }));"},
	}
	for _, c := range cases {
		if got := run(c); len(got) != 0 {
			t.Errorf("%v: unexpected %v", c, got)
		}
	}
}

func TestNextMiddlewareVersion(t *testing.T) {
	files := map[string]string{"package.json": `{"dependencies":{"next":"14.2.0"}}`, "middleware.ts": "export function middleware(r){ return checkAuth(r) }"}
	if _, ok := run(files)["web.nextjs-middleware-auth-only"]; !ok {
		t.Error("vulnerable version not reported")
	}
	files["package.json"] = `{"dependencies":{"next":"14.2.25"}}`
	if _, ok := run(files)["web.nextjs-middleware-auth-only"]; ok {
		t.Error("fixed version reported")
	}
}
