package finding

import "testing"

func TestAssignTierNeedsProof(t *testing.T) {
	flow := func(a, trust string, ok bool) *FlowEvidence {
		return &FlowEvidence{Analysis: a, SourceTrust: trust, ParseOK: ok}
	}
	cases := []struct {
		name string
		f    Finding
		want Tier
	}{
		{"pattern only", Finding{RuleID: "js.eval"}, TierLikely},
		{"custom rule", Finding{RuleID: "custom.x"}, TierLikely},
		{"remote taint", Finding{RuleID: "go.sqli", Flow: flow("taint", "remote", true)}, TierConfirmed},
		{"parse error", Finding{RuleID: "js.xss", Flow: flow("taint", "remote", false)}, TierLikely},
		{"unknown source", Finding{RuleID: "py.sql-format", Flow: flow("taint", "unknown", true)}, TierLikely},
		{"operator", Finding{RuleID: "go.sqli", Flow: flow("taint", "operator", true)}, TierReview},
		{"config", Finding{RuleID: "go.tls-skip-verify", Flow: flow("config", "constant", true)}, TierConfirmed},
		{"other scanners unchanged", Finding{RuleID: "secret.aws"}, TierConfirmed},
		{"unreachable", Finding{RuleID: "go.sqli", Reachability: ReachUnreachable, Flow: flow("taint", "remote", true)}, TierLikely},
	}
	for _, c := range cases {
		f := c.f
		AssignTier(&f)
		AssignTier(&f) // the engine runs tiering twice
		if f.Tier != c.want {
			t.Errorf("%s: %s want %s", c.name, f.Tier, c.want)
		}
	}
}
