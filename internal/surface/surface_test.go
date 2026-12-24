package surface

import "testing"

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
