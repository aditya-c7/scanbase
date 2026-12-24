package surface

import (
	"strings"
	"testing"
)

func TestMapRoutesAndBinds(t *testing.T) {
	rep := MapFiles([]Input{{
		Rel: "server.js",
		Lines: []string{
			`app.get("/search", handler)`,
			`app.listen(8080, "0.0.0.0")`,
			`const upload = multer()`,
		},
	}})
	if len(rep.Unauth) == 0 {
		t.Fatalf("expected unauthenticated route: %#v", rep)
	}
	if len(rep.Binds) == 0 {
		t.Fatalf("expected public bind: %#v", rep)
	}
	if len(rep.Uploads) == 0 {
		t.Fatalf("expected upload handler: %#v", rep)
	}
}

func scan(files map[string]string) Report {
	var in []Input
	for rel, src := range files {
		in = append(in, Input{Rel: rel, Lines: strings.Split(src, "\n")})
	}
	return MapFiles(in)
}

func TestCommentsAndDocstringsAreNotExposure(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"py docstring": {"app.py": "def run(host=None):\n    \"\"\"Set this to '0.0.0.0' to listen.\n\n    host='0.0.0.0'\n    \"\"\"\n    return host\n"},
		"py comment":   {"app.py": "# app.run(host='0.0.0.0')\n"},
		"js comment":   {"a.js": "/* app.listen(3000, '0.0.0.0') */\n// server.listen(80)\n"},
		"go comment":   {"m.go": "// http.ListenAndServe(\":8080\", nil)\n"},
		"plain string": {"a.py": "HELP = 'e.g. 0.0.0.0'\n"},
		"loopback":     {"a.js": "app.listen(3000, '127.0.0.1')", "m.go": "func f(){ http.ListenAndServe(\"127.0.0.1:80\", nil) }"},
		"test file":    {"tests/a.js": "app.listen(3000, '0.0.0.0')"},
	} {
		if rep := scan(files); len(rep.Binds) != 0 {
			t.Errorf("%s: marked exposed %v", name, rep.Binds)
		}
	}
	for name, src := range map[string]string{"a.py": "app.run(host='0.0.0.0')", "a.js": "app.listen(PORT)", "m.go": "func f(){ http.ListenAndServe(\":8080\", nil) }", "Procfile": "web: gunicorn app:app"} {
		if rep := scan(map[string]string{name: src}); len(rep.Binds) == 0 {
			t.Errorf("%s: no bind", name)
		}
	}
}

func TestPerRouteAuth(t *testing.T) {
	cases := map[string]map[string]string{
		"router middleware": {"a.js": "app.use(requireAuth)\napp.get('/x', (req,res) => {})"},
		"route middleware":  {"a.js": "app.get('/x', requireAuth, handler)"},
		"in handler":        {"a.js": "app.get('/x', async (req,res) => { const s = await getServerSession(); })"},
		"mounted router":    {"routes/admin.js": "router.get('/x', h)", "app.js": "import admin from './routes/admin'\napp.use('/admin', requireAuth, admin)"},
		"fastapi depends":   {"a.py": "@app.get('/x')\ndef x(user=Depends(get_current_user)):\n    return user\n"},
		"flask decorator":   {"a.py": "@app.route('/x')\n@login_required\ndef x():\n    return 1\n"},
		"apirouter deps":    {"a.py": "router = APIRouter(dependencies=[Depends(verify_token)])\n@router.get('/x')\ndef x():\n    return 1\n"},
		"go wrapper":        {"m.go": "func f(){ http.HandleFunc(\"/x\", requireAuth(h)) }"},
		"go use":            {"m.go": "func f(){ r.Use(AuthMiddleware())\n r.GET(\"/x\", h) }"},
	}
	for name, files := range cases {
		rep := scan(files)
		if len(rep.Entries) == 0 || len(rep.Unauth) != 0 {
			t.Errorf("%s: want authenticated, entries=%v unauth=%v", name, rep.Entries, rep.Unauth)
		}
	}
	// Auth on one route or a mention elsewhere must not cover another route.
	rep := scan(map[string]string{"a.js": "const session = 1\napp.get('/open', h)\napp.use(requireAuth)\napp.get('/closed', h)\napp.listen(3)"})
	if len(rep.Unauth) != 1 || rep.Unauth[0].Path != "/open" || !rep.Unauth[0].Public {
		t.Errorf("unauth %v", rep.Unauth)
	}
}

func TestLibraryRoutesAreNotPublic(t *testing.T) {
	rep := scan(map[string]string{"lib.js": "router.get('/x', h)"})
	if len(rep.Unauth) != 1 || rep.Unauth[0].Public {
		t.Errorf("%v", rep.Unauth)
	}
}
