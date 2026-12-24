package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/surface"
)

// Truncated and malformed input must never panic an analyzer.
func TestConfigAnalyzersSurviveTruncatedInput(t *testing.T) {
	inputs := map[string]string{
		"main.tf":                  "resource \"aws_security_group\" \"x\" {\n ingress {\n cidr_blocks = [\"0.0.0.0/0\"]\n }\n}\nlocals { a = <<EOF\n x\nEOF\n b = \"\\",
		"Dockerfile":               "FROM a AS b\nRUN <<EOF\nx\nEOF\nENV A_TOKEN \\\n",
		"compose.yml":              "services:\n  a:\n    image: redis\n    ports: [\"[::]:1:6379\", {target: 1}]\n    volumes: [a]\n",
		".github/workflows/a.yaml": "on: [pull_request_target]\njobs:\n  a:\n    steps:\n      - run: gh pr checkout 1\n",
		"a.js":                     "app.get('/x', async (req,res) => { res.cookie('session', a, {x:1}); cors({origin:true, credentials:true}) })\napp.listen(1)",
		"a.py":                     "@app.route('/webhook')\ndef f():\n    \"\"\"doc\"\"\"\n    CORS(app, supports_credentials=True)\n",
		"a.go":                     "func f(){ r.GET(\"/x\", func(c){ }) ; http.HandleFunc(\"/y\", h) }",
	}
	for name, src := range inputs {
		for i := 0; i <= len(src); i++ {
			f := cfgparse.NewFile(name, src[:i])
			file := File{Path: name, Rel: name, Content: f.Content, Lines: f.Lines}
			scanConfig([]File{file}, Config{}, surface.MapFiles([]surface.Input{{Rel: name, Lines: f.Lines}}))
		}
	}
}

func TestSurfaceScalesOnLargeRouteFiles(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 1500; i++ {
		fmt.Fprintf(&b, "function h%d(q) { return helper%d(q) }\napp.get('/r%d', (req, res) => { h%d(req.query) })\n", i, i, i, i)
	}
	start := time.Now()
	rep := surface.MapFiles([]surface.Input{{Rel: "a.js", Lines: strings.Split(b.String(), "\n")}})
	if len(rep.Entries) < 1500 {
		t.Fatal(len(rep.Entries))
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("surface mapping took %s", d)
	} else {
		t.Logf("1500 routes mapped in %s", d)
	}
}
