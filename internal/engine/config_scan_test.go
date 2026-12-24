package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scanTree(t *testing.T, files map[string]string) map[string]Finding {
	t.Helper()
	dir := t.TempDir()
	for n, c := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Scan(ScanOptions{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Finding{}
	for _, f := range res.Findings {
		got[f.RuleID] = f
	}
	return got
}

func noCombos(t *testing.T, got map[string]Finding) {
	t.Helper()
	for id := range got {
		if strings.HasPrefix(id, "combo.") {
			t.Errorf("unexpected %s: %v", id, got[id].Evidence)
		}
	}
}

func TestEntropyPlusBindNeverCombines(t *testing.T) {
	got := scanTree(t, map[string]string{
		"config.ts": "const SESSION_SECRET = \"k9Zx2Qp7Lm4Rt8Vw1Nb6Yc3Df5Gh0Js\";\n",
		"server.ts": "app.get('/x', (req, res) => res.send('ok'));\napp.listen(3000, '0.0.0.0');\n",
	})
	noCombos(t, got)
}

func TestDocstringDoesNotExposeRepo(t *testing.T) {
	dir := map[string]string{"app.py": "@app.get('/x')\ndef x(q):\n    \"\"\"Bind with host='0.0.0.0'.\"\"\"\n    eval(q)\n"}
	noCombos(t, scanTree(t, dir))
}

func TestEndToEndConfigAndCombos(t *testing.T) {
	got := scanTree(t, map[string]string{
		".github/workflows/pr.yml": "on: pull_request_target\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm test\n",
		"docker-compose.yml":       "services:\n  db:\n    image: postgres\n    ports: [\"5432:5432\"]\n    environment:\n      POSTGRES_HOST_AUTH_METHOD: trust\n",
		"Dockerfile":               "FROM node:20\nCOPY . .\n",
	})
	for _, id := range []string{"gha.pwn-request-checkout", "combo.ci-pwn-request-privileged", "compose.db-exposed", "combo.exposed-datastore-noauth", "docker.missing-user"} {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}
	if f := got["gha.pwn-request-checkout"]; f.OWASP == "" || f.Tier != "confirmed" || f.File != ".github/workflows/pr.yml" {
		t.Errorf("%s %s %s", f.OWASP, f.Tier, f.File)
	}
}

func TestInlineIgnoreSuppressesConfigFinding(t *testing.T) {
	got := scanTree(t, map[string]string{"docker-compose.yml": "services:\n  a:\n    image: x:1\n    privileged: true # scanbase:ignore compose.privileged needed for dind\n    ports: [\"80:80\"]\n"})
	if _, ok := got["compose.privileged"]; ok {
		t.Error("not suppressed")
	}
	noCombos(t, got)
}
