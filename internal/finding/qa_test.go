package finding

import "testing"

func TestDuplicateFindingsGetUniqueStableFingerprints(t *testing.T) {
	make3 := func() []Finding {
		f := Finding{RuleID: "js.xss", File: "a.js", Snippet: "res.send(x)"}
		a, b, c := f, f, f
		a.Line, b.Line, c.Line = 30, 10, 20
		return []Finding{a, b, c}
	}
	fs := make3()
	AssignFingerprints(fs)
	if fs[0].Fingerprint == fs[1].Fingerprint || fs[0].Fingerprint == fs[2].Fingerprint || fs[1].Fingerprint == fs[2].Fingerprint {
		t.Fatalf("fingerprints collide: %+v", fs)
	}
	if fs[1].Fingerprint != StableFingerprint(fs[1]) {
		t.Fatal("first occurrence must keep the stable fingerprint")
	}
	again := append([]Finding(nil), fs...)
	AssignFingerprints(again)
	for i := range fs {
		if again[i].Fingerprint != fs[i].Fingerprint {
			t.Fatal("not idempotent")
		}
	}
}

func TestDevOnlyAdvisoriesDoNotGrade(t *testing.T) {
	f := Finding{Category: CatDependency, Tier: TierLikely, Reachability: ReachDevOnly}
	if f.CountsTowardGrade() {
		t.Fatal("dev-only advisory graded")
	}
	f.KEV = true
	if !f.CountsTowardGrade() {
		t.Fatal("exploited dev advisory must be graded")
	}
}
