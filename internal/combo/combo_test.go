package combo

import (
	"testing"

	"github.com/aditya-c7/faultline/internal/finding"
	"github.com/aditya-c7/faultline/internal/surface"
)

func TestToxicCombos(t *testing.T) {
	surf := surface.Report{
		Binds:  []surface.Entry{{Kind: "bind", File: "server.js", Detail: "binds 0.0.0.0", Public: true}},
		Unauth: []surface.Entry{{Kind: "http", File: "server.js", Detail: "GET /search", Auth: "unauthenticated"}},
		Entries: []surface.Entry{
			{Kind: "bind", File: "server.js", Public: true},
			{Kind: "http", File: "server.js", Detail: "POST /login", Auth: "unauthenticated", Public: true},
		},
	}
	fs := []finding.Finding{
		{RuleID: "secret.aws-akia", Category: finding.CatSecret, Severity: finding.SeverityCritical, Tier: finding.TierConfirmed, File: "leaked.env", Line: 1},
		{RuleID: "js.sql-interp", Category: finding.CatSQLi, Severity: finding.SeverityCritical, File: "server.js", Line: 4},
		{RuleID: "supply.install-script", Severity: finding.SeverityCritical, File: "package.json"},
		{RuleID: "supply.non-registry", Severity: finding.SeverityHigh, File: "package.json"},
		{RuleID: "go.jwt-hardcoded", Category: finding.CatJWT, Severity: finding.SeverityHigh, File: "auth.go"},
		{RuleID: "osv.CVE-1", Severity: finding.SeverityCritical, Reachability: finding.ReachReachable, File: "package-lock.json", Title: "lodash"},
		{RuleID: "docker.missing-user", File: "Dockerfile", Snippet: "USER root"},
	}
	got := Find(fs, surf)
	ids := map[string]bool{}
	for _, f := range got {
		ids[f.RuleID] = true
		if len(f.Evidence) == 0 {
			t.Fatalf("combo missing evidence: %#v", f)
		}
	}
	for _, id := range []string{"combo.exposed-cve", "combo.exposed-secret", "combo.unauth-injection", "combo.root-cve-port", "combo.install-unpinned", "combo.weak-jwt-auth"} {
		if !ids[id] {
			t.Errorf("missing %s in %#v", id, got)
		}
	}
}
