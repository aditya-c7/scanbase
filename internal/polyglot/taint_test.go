package polyglot

import (
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

type tc struct {
	name, file, src, rule string
	tier                  finding.Tier // empty with a rule means: must not be reported
}

func run(t *testing.T, cases []tc) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs := Analyze(c.file, []byte(c.src))
			var got []finding.Finding
			for i := range fs {
				finding.AssignTier(&fs[i])
				if c.rule == "" || fs[i].RuleID == c.rule {
					got = append(got, fs[i])
				}
			}
			switch {
			case c.tier == "":
				for _, f := range got {
					if f.Tier != finding.TierSuppressed && (c.rule != "" || f.Tier != finding.TierReview) {
						t.Errorf("unexpected %s %s line %d %v", f.RuleID, f.Tier, f.Line, f.Evidence)
					}
				}
			case len(got) == 0:
				t.Fatalf("missing %s; got %d other findings: %v", c.rule, len(fs), ids(fs))
			case got[0].Tier != c.tier:
				t.Fatalf("%s tier = %s, want %s (%v)", c.rule, got[0].Tier, c.tier, got[0].Evidence)
			}
		})
	}
}

func ids(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID+"/"+string(f.Tier))
	}
	return out
}

const express = "const express = require('express');\nconst app = express();\n"

func handler(body string) string {
	return express + "app.post('/x', async (req, res) => {\n" + body + "\n});\n"
}

func TestJSTruePositives(t *testing.T) {
	c := finding.TierConfirmed
	run(t, []tc{
		{"sql multi-line", "a.js", handler("const name = req.query.name;\nconst q = \"SELECT * FROM u WHERE n = '\" + name + \"'\";\nawait pool.query(q);"), "js.sql-interp", c},
		{"sql destructured template", "a.ts", handler("const { id } = req.query;\nawait db.query(`SELECT * FROM u\n WHERE id = ${id}`);"), "js.sql-interp", c},
		{"cmdi variable", "a.js", "const { exec } = require('child_process');\n" + handler("const cmd = req.body.cmd;\nexec(cmd);"), "js.child-process", c},
		{"cmdi esm alias", "a.mjs", "import { execSync as run } from 'node:child_process';\n" + handler("run(`ls ${req.query.dir}`);"), "js.child-process", c},
		{"spawn shell", "a.js", "const cp = require('child_process');\n" + handler("cp.spawn('ls', [req.query.d], { shell: true });"), "js.child-process", c},
		{"ssrf fetch", "a.js", handler("const u = req.query.url;\nawait fetch(u);"), "js.ssrf", c},
		{"ssrf axios", "a.js", "const axios = require('axios');\n" + handler("const target = req.body.u;\nawait axios.get(target);"), "js.ssrf", c},
		{"ssrf hono", "a.ts", "app.get('/p', async (c) => {\n const url = c.req.query('url');\n return fetch(url);\n});", "js.ssrf", c},
		{"path", "a.js", "const fs = require('fs');\nconst path = require('path');\n" + handler("const p = path.join(__dirname, 'public', req.query.f);\nawait fs.promises.readFile(p);"), "js.path", c},
		{"html after branch", "a.js", handler("if (x) { res.type('text/plain'); }\nres.send(req.query.q);"), "js.xss", c},
		{"xss concat", "a.js", handler("res.send('<h1>' + req.query.title + '</h1>');"), "js.xss", c},
		{"redirect", "a.js", handler("res.redirect(req.query.next);"), "js.redirect", c},
		{"helper", "a.js", "function find(n) {\n return db.query('SELECT * FROM u WHERE n=' + n);\n}\n" + handler("find(req.query.n);"), "js.sql-interp", c},
		{"promise chain", "a.js", handler("fetch(req.query.u).then(r => r.text());"), "js.ssrf", c},
		{"proto", "a.js", "const _ = require('lodash');\n" + handler("_.merge({}, req.body);"), "js.prototype-pollution", c},
		{"nosql", "a.js", handler("await User.findOne({ email: req.body.email, password: req.body.password });"), "js.nosql-injection", c},
		{"server action", "a.ts", "'use server';\nexport async function save(name: string) {\n  await db.query(`insert into t values ('${name}')`);\n}", "js.sql-interp", c},
		{"dsih request", "a.tsx", "export function P({}) {\n  const h = location.hash;\n  return <div dangerouslySetInnerHTML={{ __html: h }} />;\n}", "js.dangerous-html", c},
		{"eval request", "a.js", handler("eval(req.body.code);"), "js.eval", c},
		{"jwt secret", "a.js", "const jwt = require('jsonwebtoken');\njwt.sign({a:1}, 'supersecret');", "js.jwt-hardcoded-secret", c},
		{"jwt none", "a.js", "const jwt = require('jsonwebtoken');\njwt.verify(t, k, { algorithms: ['none'] });", "js.jwt-alg-none", c},
		{"unknown helper is likely", "a.js", "export function byName(name) {\n return db.query('SELECT * FROM u WHERE n=' + name);\n}", "js.sql-interp", finding.TierLikely},
		{"env is review", "a.js", "db.query('SELECT * FROM ' + process.env.TABLE);", "js.sql-interp", finding.TierReview},
	})
}

func TestJSFalsePositives(t *testing.T) {
	run(t, []tc{
		{"constant template", "a.js", "const TABLE = 'users';\ndb.query(`SELECT * FROM ${TABLE}`);", "js.sql-interp", ""},
		{"bound params", "a.js", handler("await db.query('SELECT * FROM u WHERE id = $1', [req.query.id]);"), "", ""},
		{"tagged template", "a.ts", handler("await sql`SELECT * FROM u WHERE id = ${req.query.id}`;\nawait prisma.$queryRaw`SELECT * FROM u WHERE id = ${req.query.id}`;"), "", ""},
		{"placeholders", "a.js", handler("const ph = req.body.ids.map(() => '?').join(',');\nawait db.query('SELECT * FROM u WHERE id IN (' + ids.map(i => '?').join(',') + ')', req.body.ids);"), "", ""},
		{"numeric", "a.js", handler("const id = Number(req.query.id);\ndb.query('SELECT * FROM u WHERE id=' + id);"), "js.sql-interp", ""},
		{"static dsih", "a.tsx", "export const A = () => <div dangerouslySetInnerHTML={{ __html: '<b>hi</b>' }} />;", "js.dangerous-html", ""},
		{"purified dsih", "a.tsx", "import DOMPurify from 'dompurify';\nexport const A = ({h}) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(h) }} />;", "js.dangerous-html", ""},
		{"static innerHTML", "a.js", "el.innerHTML = '<span>loading...</span>';", "", ""},
		{"execFile argv", "a.js", "const { execFile } = require('child_process');\n" + handler("execFile('ls', [req.query.dir]);"), "", ""},
		{"regexp exec", "a.js", handler("const m = /a(b)/.exec(req.query.q);"), "", ""},
		{"constant eval", "a.js", "eval('1+1');", "", ""},
		{"json response", "a.js", handler("res.send({ ok: true, q: req.query.q });\nres.json(req.body);\nres.status(200).json({ n: req.query.n });"), "", ""},
		{"fixed host", "a.js", handler("await fetch('https://api.example.com/v1/' + req.query.id);\nawait fetch(`https://api.example.com/u/${encodeURIComponent(req.query.id)}`);"), "js.ssrf", ""},
		{"same origin redirect", "a.js", handler("res.redirect('/home?next=' + req.query.next);"), "js.redirect", ""},
		{"allowlist", "a.js", handler("const u = req.query.u;\nif (!ALLOWED.has(u)) return res.sendStatus(400);\nawait fetch(u);"), "js.ssrf", ""},
		{"path containment", "a.js", "const fs = require('fs');\nconst path = require('path');\n" + handler("const p = path.resolve(BASE, req.query.f);\nif (!p.startsWith(BASE + path.sep)) { throw new Error('no'); }\nfs.readFileSync(p);"), "js.path", ""},
		{"escaped xss", "a.js", "const escapeHtml = require('escape-html');\n" + handler("res.send('<p>' + escapeHtml(req.query.q) + '</p>');"), "js.xss", ""},
		{"markdown response", "a.js", handler("if (req.headers.accept) {\n res.setHeader('Content-Type', 'text/markdown');\n res.status(200).send(render(req.query.q) + req.query.q);\n return;\n}"), "js.xss", ""},
		{"text type chain", "a.js", handler("res.type('text/plain').send(req.query.q);"), "js.xss", ""},
		{"comment and string", "a.js", "// db.query('SELECT ' + req.query.x)\nconst s = \"eval(req.body)\";", "", ""},
		{"client fetch", "a.ts", "export async function load(id: string) {\n return fetch('/api/items/' + id);\n}", "", ""},
	})
}

const flask = "from flask import Flask, request\napp = Flask(__name__)\n"

func view(body string) string { return flask + "@app.route('/x')\ndef x():\n" + body }

func TestPythonTruePositives(t *testing.T) {
	c := finding.TierConfirmed
	run(t, []tc{
		{"sql percent multi-line", "a.py", view("    name = request.args.get('n')\n    q = \"SELECT * FROM u WHERE n = '%s'\" % name\n    db.execute(q)\n"), "py.sql-format", c},
		{"sql fstring", "a.py", view("    n = request.form['n']\n    cur.execute(f\"SELECT * FROM u WHERE n = '{n}'\")\n"), "py.sql-format", c},
		{"fastapi param", "a.py", "from fastapi import FastAPI, Query\napp = FastAPI()\n@app.get('/i')\nasync def items(q: str = Query(...)):\n    db.execute('SELECT * FROM i WHERE q=' + q)\n", "py.sql-format", c},
		{"django raw", "a.py", "def v(request):\n    User.objects.raw(\"SELECT * FROM u WHERE n='%s'\" % request.GET['n'])\n", "py.sql-format", c},
		{"path send_file", "a.py", "import os\nfrom flask import send_file\n" + view("    return send_file(os.path.join('uploads', request.args.get('file')))\n"), "py.path", c},
		{"path open", "a.py", view("    p = request.args['p']\n    with open('/srv/' + p) as f:\n        return f.read()\n"), "py.path", c},
		{"ssrf", "a.py", "import requests\n" + view("    u = request.args.get('url')\n    return requests.get(u).text\n"), "py.ssrf", c},
		{"ssrf httpx client", "a.py", "import httpx\n" + view("    client = httpx.Client()\n    client.get(request.args['u'])\n"), "py.ssrf", c},
		{"cmdi", "a.py", "import subprocess\n" + view("    host = request.args['h']\n    subprocess.check_output('ping -c 1 ' + host, shell=True)\n"), "py.shell-true", c},
		{"os.system alias", "a.py", "from os import system as sh\n" + view("    sh('ls ' + request.args['d'])\n"), "py.shell-true", c},
		{"pickle", "a.py", "import pickle\n" + view("    return pickle.loads(request.data)\n"), "py.pickle", c},
		{"yaml request", "a.py", "import yaml\n" + view("    yaml.load(request.data, Loader=yaml.Loader)\n"), "py.yaml-load", c},
		{"ssti", "a.py", "from flask import render_template_string\n" + view("    return render_template_string(request.args.get('t'))\n"), "py.ssti", c},
		{"redirect", "a.py", "from flask import redirect\n" + view("    return redirect(request.args['next'])\n"), "py.redirect", c},
		{"helper", "a.py", "def run(q):\n    db.execute('SELECT * FROM t WHERE a=' + q)\n" + view("    run(request.args['q'])\n"), "py.sql-format", c},
		{"tls", "a.py", "import requests\nrequests.get('https://x.test', verify=False)\n", "py.tls-verify", c},
		{"unknown source is likely", "a.py", "cur.execute(f\"SELECT {x}\")\n", "py.sql-format", finding.TierLikely},
	})
}

func TestPythonFalsePositives(t *testing.T) {
	run(t, []tc{
		{"qmark", "a.py", view("    db.execute('SELECT * FROM u WHERE n = ?', (request.args['n'],))\n    db.execute('SELECT * FROM u WHERE n = %s', [request.args['n']])\n"), "", ""},
		{"constant table dict", "a.py", "TABLES = {'u': 'users', 'o': 'orders'}\n" + view("    t = TABLES[request.args['t']]\n    cur.execute('SELECT * FROM %s' % t)\n"), "py.sql-format", ""},
		{"placeholder join", "a.py", view("    ids = request.json['ids']\n    ph = ','.join(['?' for _ in ids])\n    cur.execute('SELECT * FROM u WHERE id IN (%s)' % ph, ids)\n"), "py.sql-format", ""},
		{"int cast", "a.py", view("    n = int(request.args['n'])\n    cur.execute(f'SELECT * FROM u LIMIT {n}')\n"), "py.sql-format", ""},
		{"constant eval pickle shell", "a.py", "import pickle, subprocess\neval('1+1')\npickle.loads(b'x')\nsubprocess.run('ls -la', shell=True)\n", "", ""},
		{"argv list", "a.py", "import subprocess\n" + view("    subprocess.run(['ping', '-c', '1', request.args['h']])\n"), "", ""},
		{"shlex", "a.py", "import subprocess, shlex\n" + view("    subprocess.run('ping ' + shlex.quote(request.args['h']), shell=True)\n"), "py.shell-true", ""},
		{"secure filename", "a.py", "from werkzeug.utils import secure_filename\n" + view("    open('/srv/' + secure_filename(request.args['f']))\n"), "py.path", ""},
		{"safe yaml", "a.py", "import yaml\nyaml.load(d, Loader=yaml.SafeLoader)\nyaml.safe_load(d)\n", "py.yaml-load", ""},
		{"allowlist", "a.py", "import requests\n" + view("    u = request.args['u']\n    if u not in ALLOWED:\n        abort(400)\n    requests.get(u)\n"), "py.ssrf", ""},
		{"fixed host", "a.py", "import requests\n" + view("    requests.get(f\"https://api.example.com/v1/{request.args['id']}\")\n"), "py.ssrf", ""},
		{"flask config exec", "a.py", "def from_pyfile(self, filename):\n    with open(filename, mode='rb') as config_file:\n        exec(compile(config_file.read(), filename, 'exec'), d.__dict__)\n", "", ""},
		{"flask startup eval", "a.py", "import os\ndef shell_command():\n    startup = os.environ.get('PYTHONSTARTUP')\n    with open(startup) as f:\n        eval(compile(f.read(), startup, 'exec'), ctx)\n", "", ""},
		{"docstring", "a.py", "def f():\n    \"\"\"eval(x) and cur.execute(f'{x}')\"\"\"\n    return 1\n", "", ""},
	})
}

func TestParseFailureFallsBackToReview(t *testing.T) {
	run(t, []tc{{"broken python", "a.py", "def (:\n    eval(x)\n", "py.eval", finding.TierReview}})
}

func TestDeterministic(t *testing.T) {
	src := []byte(view("    n = request.args['n']\n    db.execute('SELECT ' + n)\n    eval(n)\n    open(n)\n"))
	first := ids(Analyze("a.py", src))
	for i := 0; i < 20; i++ {
		got := ids(Analyze("a.py", src))
		if len(got) != len(first) {
			t.Fatalf("run %d: %v vs %v", i, got, first)
		}
		for j := range got {
			if got[j] != first[j] {
				t.Fatalf("run %d order: %v vs %v", i, got, first)
			}
		}
	}
}
