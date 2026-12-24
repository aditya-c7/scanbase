package combo

import (
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/iac"
	"github.com/aditya-c7/scanbase/internal/surface"
)

func surf(files map[string]string) surface.Report {
	var in []surface.Input
	for rel, src := range files {
		in = append(in, surface.Input{Rel: rel, Lines: strings.Split(src, "\n")})
	}
	return surface.MapFiles(in)
}

func n(rule, file string, line int, cat finding.Category) finding.Finding {
	return finding.Finding{RuleID: rule, File: file, Line: line, Category: cat, Severity: finding.SeverityCritical,
		Tier: finding.TierConfirmed, Confidence: finding.ConfidenceHigh, Reachability: finding.ReachPotentially, Title: rule}
}

func ids(fs []finding.Finding) map[string]finding.Finding {
	m := map[string]finding.Finding{}
	for _, f := range fs {
		m[f.RuleID] = f
	}
	return m
}

const app = "app.get('/search', (req, res) => {\n  db.query(req.query.q)\n})\napp.get('/login', (req,res) => {})\napp.listen(80, '0.0.0.0')\n"

func TestPositiveCombos(t *testing.T) {
	s := surf(map[string]string{"server.js": app, "package.json": "{}"})
	cve := n("osv.GHSA-1", "package-lock.json", 1, finding.CatDependency)
	cve.Reachability = finding.ReachReachable
	install := n("supply.install-script", "package.json", 1, finding.CatSupply)
	pwn := n("gha.pwn-request-checkout", ".github/workflows/a.yml", 9, finding.CatCICD)
	pwn.Evidence = []string{"token: write", "untrusted code executed"}
	inj := n("gha.expression-injection", ".github/workflows/b.yml", 9, finding.CatCICD)
	inj.Evidence = []string{"token: permissions not declared"}
	db := n("compose.db-exposed", "compose.yml", 4, finding.CatCompose)
	auth := n("compose.db-no-auth", "compose.yml", 6, finding.CatCompose)
	db.EnclosingSymbol, auth.EnclosingSymbol = "db", "db"
	sock := n("compose.docker-sock", "compose.yml", 9, finding.CatCompose)
	sock.EnclosingSymbol = "api"
	root := n("docker.missing-user", "Dockerfile", 1, finding.CatDocker)
	fs := []finding.Finding{
		n("js.sql-interp", "server.js", 2, finding.CatSQLi), cve, install, pwn, inj, db, auth, sock, root,
		n("supply.non-registry", "package.json", 2, finding.CatSupply),
		n("go.jwt-hardcoded-secret", "auth.go", 3, finding.CatJWT),
		n("web.public-env-secret", "client.ts", 1, finding.CatSecret),
		n("web.env-dump-endpoint", "server.js", 4, finding.CatWebConfig),
	}
	got := ids(Find(fs, s, iac.Service{File: "compose.yml", Rel: "compose.yml", Name: "api", Public: true, Dockerfile: "Dockerfile"}))
	for id, cwe := range map[string]string{
		"combo.unauth-injection": "CWE-74", "combo.public-reachable-cve": "CWE-1395", "combo.public-secret": "CWE-798",
		"combo.exposed-datastore-noauth": "CWE-306", "combo.ci-pwn-request-privileged": "CWE-829",
		"combo.ci-injection-privileged": "CWE-94", "combo.docker-sock-exposed-app": "CWE-250",
		"combo.root-container-exposed": "CWE-250", "combo.unauth-debug": "CWE-489",
		"combo.weak-jwt-auth": "CWE-347", "combo.install-unpinned": "CWE-829",
	} {
		f, ok := got[id]
		if !ok {
			t.Errorf("missing %s", id)
			continue
		}
		if f.CWE != cwe || len(f.Evidence) < 2 || len(f.Trace) < 2 {
			t.Errorf("%s: cwe %s evidence %v", id, f.CWE, f.Evidence)
		}
	}
	if f := got["combo.ci-injection-privileged"]; f.Tier != finding.TierLikely || f.Severity != finding.SeverityHigh {
		t.Errorf("undeclared permissions must be likely/high: %s %s", f.Tier, f.Severity)
	}
}

func TestIneligibleNodesNeverCombine(t *testing.T) {
	s := surf(map[string]string{"server.js": app})
	sqli := n("js.sql-interp", "server.js", 2, finding.CatSQLi)
	review, low, suppressed, weak := sqli, sqli, sqli, sqli
	review.Tier = finding.TierReview
	low.Severity = finding.SeverityLow
	suppressed.Tier = finding.TierSuppressed
	weak.Tier, weak.Confidence = finding.TierLikely, finding.ConfidenceLow
	unreachable := n("osv.X", "package-lock.json", 1, finding.CatDependency)
	unreachable.Reachability = finding.ReachUnreachable
	potential := n("osv.Y", "package-lock.json", 1, finding.CatDependency)
	cases := []finding.Finding{
		review, low, suppressed, weak, unreachable, potential,
		n("secret.entropy", "server.js", 2, finding.CatSecret),
		n("secret.history.entropy", "public/x.js", 1, finding.CatSecret),
		n("secret.aws-akia", "leaked.env", 1, finding.CatSecret), // present, but not served
		n("supply.typosquat", "package.json", 1, finding.CatSupply),
		n("js.sql-interp", "util.js", 2, finding.CatSQLi), // no route reaches it
		n("web.public-env-secret", "tests/c.ts", 1, finding.CatSecret),
		n("docker.missing-user", "Dockerfile", 1, finding.CatDocker), // root alone is not a port
	}
	for _, f := range cases {
		if got := Find([]finding.Finding{f}, s); len(got) != 0 {
			t.Errorf("%s %s/%s produced %v", f.RuleID, f.Tier, f.File, got[0].RuleID)
		}
	}
}

func TestNoExposureNoCombo(t *testing.T) {
	lib := surf(map[string]string{"server.js": "app.get('/search', (req, res) => {\n  db.query(req.query.q)\n})\n// app.listen(1, '0.0.0.0')"})
	cve := n("osv.X", "package-lock.json", 1, finding.CatDependency)
	cve.Reachability = finding.ReachReachable
	if got := Find([]finding.Finding{n("js.sql-interp", "server.js", 2, finding.CatSQLi), cve}, lib); len(got) != 0 {
		t.Errorf("%v", got)
	}
}
