package polyglot

import (
	"testing"

	"github.com/aditya-c7/faultline/internal/finding"
)

func TestChildProcessRequiresBinding(t *testing.T) {
	src := []byte(`
sqliteDb.exec("SELECT 1");
regex.exec(user);
stmt.exec(sql);
`)
	for _, f := range Analyze("db.js", src) {
		if f.RuleID == "js.child-process" {
			t.Fatalf("unbound exec must not fire: %#v", f)
		}
	}
	bound := []byte("const { exec } = require('node:child_process');\nexec(`ls ${user}`);\n")
	found := false
	for _, f := range Analyze("run.js", bound) {
		if f.RuleID == "js.child-process" {
			found = true
		}
	}
	if !found {
		t.Fatal("bound child_process exec should fire")
	}
}

func TestEvalIgnoresCommentsAndDowngradesConstants(t *testing.T) {
	src := []byte(`
// eval(user)
/* eval(payload) */
const msg = "eval(user)";
eval('__probe__');
const body = "return 1";
new Function(body);
`)
	var evals []finding.Finding
	for _, f := range Analyze("probe.js", src) {
		if f.RuleID == "js.eval" || f.RuleID == "js.new-function" {
			evals = append(evals, f)
		}
	}
	if len(evals) != 2 {
		t.Fatalf("expected constant eval and Function only, got %#v", evals)
	}
	for _, f := range evals {
		if f.Tier != finding.TierReview || f.Severity != finding.SeverityLow {
			t.Fatalf("constant call should be review/low: %#v", f)
		}
		ok := false
		for _, ev := range f.Evidence {
			if ev == "constant string literal argument" {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("missing constant evidence: %#v", f)
		}
	}
}
