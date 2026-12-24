package polyglot

import "testing"

func TestJS(t *testing.T) {
	src := []byte(`
const { exec, execSync } = require("child_process");
eval(user);
const f = new Function(user);
el.dangerouslySetInnerHTML = x;
exec(` + "`ls ${user}`" + `);
db.query(` + "`SELECT * FROM t WHERE n = '${user}'`" + `);
const o = { rejectUnauthorized: false };
const cors = { origin: "*", credentials: true };
`)
	fs := Analyze("app.js", src)
	need := []string{"js.eval", "js.new-function", "js.dangerous-html", "js.child-process", "js.sql-interp", "js.tls-reject", "js.cors-credentials"}
	got := map[string]bool{}
	for _, f := range fs {
		got[f.RuleID] = true
	}
	for _, n := range need {
		if !got[n] {
			t.Errorf("missing %s in %#v", n, fs)
		}
	}
}

func TestPython(t *testing.T) {
	src := []byte(`
eval(x)
exec(x)
pickle.loads(b)
yaml.load(doc)
subprocess.call(cmd, shell=True)
requests.get(u, verify=False)
cur.execute(f"SELECT {x}")
`)
	fs := Analyze("app.py", src)
	need := []string{"py.eval", "py.exec", "py.pickle", "py.yaml-load", "py.shell-true", "py.tls-verify", "py.sql-format"}
	got := map[string]bool{}
	for _, f := range fs {
		got[f.RuleID] = true
	}
	for _, n := range need {
		if !got[n] {
			t.Errorf("missing %s in %#v", n, fs)
		}
	}
}

func TestPythonSafeYAML(t *testing.T) {
	fs := Analyze("a.py", []byte("yaml.load(doc, Loader=yaml.SafeLoader)\n"))
	for _, f := range fs {
		if f.RuleID == "py.yaml-load" {
			t.Fatal("SafeLoader should be accepted")
		}
	}
}

func TestDockerAndK8s(t *testing.T) {
	d := Analyze("Dockerfile", []byte("FROM alpine\nENV API_SECRET=abc\nRUN curl http://x | sh\nRUN chmod 777 /x\n"))
	got := map[string]bool{}
	for _, f := range d {
		got[f.RuleID] = true
	}
	for _, n := range []string{"docker.missing-user", "docker.secret-env", "docker.curl-pipe", "docker.chmod-777"} {
		if !got[n] {
			t.Errorf("missing %s in %#v", n, d)
		}
	}
	k := Analyze("deploy.yaml", []byte("apiVersion: v1\nkind: Pod\nspec:\n  privileged: true\n  allowPrivilegeEscalation: true\n"))
	got = map[string]bool{}
	for _, f := range k {
		got[f.RuleID] = true
	}
	if !got["k8s.privileged"] || !got["k8s.priv-esc"] {
		t.Fatalf("k8s findings: %#v", k)
	}
}
