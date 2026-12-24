package secrets

import (
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

func TestKnownSecrets(t *testing.T) {
	aws := "AKIA" + "QWERTYUIOPASDFGH"
	body := "abcdefghijklmnopqrstuvwxyz1234"
	gh := "ghp_" + body + Checksum(body)
	st := "sk_live_" + "51H8realishStripeKeyValue99"
	src := []byte("key = " + aws + "\ngh = " + gh + "\nst = " + st + "\n")
	fs := ScanFile("cfg.env", src)
	if len(fs) < 3 {
		t.Fatalf("expected secrets, got %#v", fs)
	}
	for _, f := range fs {
		if f.Tier == finding.TierReview {
			t.Fatalf("production secret downgraded: %#v", f)
		}
		if len(f.Evidence) == 0 {
			t.Fatalf("missing evidence: %#v", f)
		}
	}
}

func TestPlaceholderDowngrade(t *testing.T) {
	src := []byte("aws = AKIAIOSFODNN7EXAMPLE\npassword = \"changeme-value-here\"\n")
	fs := ScanFile("cfg.env", src)
	if len(fs) == 0 {
		t.Fatal("placeholder must be retained as review, not dropped")
	}
	for _, f := range fs {
		if f.Tier != finding.TierReview {
			t.Fatalf("placeholder should be review: %#v", f)
		}
		if len(f.Evidence) == 0 {
			t.Fatal("downgrade needs evidence")
		}
	}
}

func TestFixturePathDowngrade(t *testing.T) {
	aws := "AKIA" + "QWERTYUIOPASDFGH"
	fs := ScanFile("tests/fixtures/creds.env", []byte("key="+aws+"\n"))
	if len(fs) == 0 {
		t.Fatal("expected finding")
	}
	if fs[0].Tier != finding.TierReview || fs[0].Reachability != finding.ReachTestOnly {
		t.Fatalf("fixture secret: %#v", fs[0])
	}
}

func TestEntropyAndIgnore(t *testing.T) {
	if Shannon("aaaaaaaaaaaaaaaa") >= 3.7 {
		t.Fatal("low entropy")
	}
	token := "k7Qm2pL9xR4wN8sT1vB6"
	if Shannon(token) < 3.7 {
		t.Fatal("high entropy expected")
	}
	src := []byte("api_key = \"" + token + "cD0e\"\n")
	if len(ScanFile("a.go", src)) == 0 {
		t.Fatal("expected entropy finding")
	}
	ignored := []byte("api_key = \"" + token + "cD0e\" // scanbase:ignore\n")
	fs := ScanFile("a.go", ignored)
	if len(fs) == 0 || fs[0].Tier != finding.TierSuppressed {
		t.Fatalf("ignore should suppress, got %#v", fs)
	}
}

func TestSkipLockfile(t *testing.T) {
	aws := "AKIA" + "QWERTYUIOPASDFGH"
	if fs := ScanFile("package-lock.json", []byte(aws)); len(fs) != 0 {
		t.Fatalf("lockfile should be allowlisted: %#v", fs)
	}
}
