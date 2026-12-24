package polyglot

import (
	"fmt"
	"reflect"
	"sync"
	"testing"
)

// Parsers are shared across scan workers, so results under load must match a
// sequential run for every language.
func TestAnalyzeConcurrentMatchesSequential(t *testing.T) {
	type input struct {
		path string
		src  []byte
	}
	var in []input
	for i := 0; i < 24; i++ {
		py := fmt.Sprintf("from flask import request\nimport os\n\n@app.route('/r%d')\ndef h%d():\n    cmd = request.args.get('c')\n    os.system(cmd)\n", i, i)
		js := fmt.Sprintf("const cp = require('child_process')\napp.get('/r%d', (req, res) => {\n  const c = req.query.c\n  cp.exec(c)\n})\n", i)
		for _, f := range []struct{ ext, body string }{{"py", py}, {"js", js}, {"ts", js}, {"tsx", js}} {
			in = append(in, input{fmt.Sprintf("app%d.%s", i, f.ext), []byte(f.body)})
		}
	}
	want := make([]any, len(in))
	for i, f := range in {
		got := Analyze(f.path, f.src)
		if len(got) == 0 {
			t.Fatalf("%s: no findings", f.path)
		}
		want[i] = got
	}
	for round := 0; round < 4; round++ {
		var wg sync.WaitGroup
		for i, f := range in {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if got := Analyze(f.path, f.src); !reflect.DeepEqual(any(got), want[i]) {
					t.Errorf("%s: concurrent result differs", f.path)
				}
			}()
		}
		wg.Wait()
	}
}
