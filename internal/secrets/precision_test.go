package secrets

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

func TestBotNamesAndOtherNoiseNeverMatch(t *testing.T) {
	for _, line := range []string{
		`const uaTokens = [{ token: "Claude-SearchBot" }]`,
		`uaTokens: [{ token: "Claude-SearchBot", vendor: "anthropic" }],`,
		`token: "Claude-SearchBot/1.0"`,
		`token: "PerplexityBot-Crawler2"`,
		`authToken: "550e8400-e29b-41d4-a716-446655440000"`,
		`token = "9fceb02d0ae598e95dc970b74767f19372d61af8"`,
		`secret = "sha512-9fceb02d0ae598e95dc970b74767f19372d61af8abc+/=="`,
		`authImage: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg"`,
		`authUrl: "https://example.org/oauth/v2/authorize?x=1"`,
		`tokenKey: "errors.auth.invalid_token"`,
		`secretHeader: "X-Super-Secret-Header-9f3c1"`,
		`token: "Mozilla/5.0 (compatible; Googlebot/2.1)"`,
		`authVersion: "1.2.3-beta.4"`,
		`author: "k7Qm2pL9xR4wN8sT1vB6cD0e"`,
		`password = process.env.DATABASE_PASSWORD`,
	} {
		if fs := ScanFile("src/registry.ts", []byte(line)); len(fs) != 0 {
			t.Errorf("%s matched %s", line, fs[0].RuleID)
		}
	}
	for _, line := range []string{`api_key = "k7Qm2pL9xR4wN8sT1vB6cD0e"`, `const clientSecret = 'Zq8!vR2#mK5@pL9$wX3^'`} {
		if fs := ScanFile("src/a.ts", []byte(line)); len(fs) != 1 {
			t.Errorf("%s: %d findings", line, len(fs))
		}
	}
	if len(ScanFile(".env", []byte("API_SECRET=k7Qm2pL9xR4wN8sT1vB6cD0e"))) != 1 {
		t.Error("unquoted env value missed")
	}
	if fs := ScanFile("docs/config.rst", []byte(`SECRET_KEY = "k7Qm2pL9xR4wN8sT1vB6cD0e"`)); len(fs) != 1 || fs[0].Tier != finding.TierReview {
		t.Errorf("documentation example should be review: %#v", fs)
	}
}

func TestGitHubChecksum(t *testing.T) {
	// revoked example published with GitHub's token format write-ups
	real := "ghp_" + "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ" + "0mLq17"
	if !ValidChecksum(real) || ValidChecksum(real[:len(real)-1]+"8") {
		t.Fatal("checksum")
	}
	bad := ScanFile("a.env", []byte("t="+real[:len(real)-1]+"8"))
	if len(bad) != 1 || bad[0].Tier != finding.TierReview {
		t.Fatalf("%#v", bad)
	}
	good := ScanFile("a.env", []byte("t="+real))
	if len(good) != 1 || good[0].Tier == finding.TierReview || good[0].Confidence != finding.ConfidenceHigh {
		t.Fatalf("%#v", good)
	}
}

func TestProviderRules(t *testing.T) {
	x := func(n int) string { return strings.Repeat("aB3dE5gH7j", 10)[:n] }
	npm := "npm_" + x(30) + Checksum(x(30))
	cases := map[string]string{
		"secret.npm":            npm,
		"secret.github-token":   "gho_" + x(30) + Checksum(x(30)),
		"secret.stripe":         "rk_live_" + x(30),
		"secret.slack-token":    "xox" + "b-1234567890-1234567890-" + x(24),
		"secret.gcp-api-key":    "AIza" + x(35),
		"secret.sendgrid":       "SG." + x(22) + "." + x(43),
		"secret.gitlab":         "glpat-" + x(20),
		"secret.supabase":       "sb_secret_" + x(30),
		"secret.anthropic":      "sk-ant-api03-" + x(40),
		"secret.openai":         "sk-proj-" + x(40),
		"secret.xai":            "xai-" + x(40),
		"secret.db-url":         "redis://app:" + "s8Kd93jfQ" + "@cache.internal:6379/0",
		"secret.jwt":            "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJlc2lnbmF0dXJl",
		"secret.stripe-webhook": "whsec_" + x(40),
	}
	for id, val := range cases {
		fs := ScanFile("prod.env", []byte("V="+val))
		if len(fs) != 1 || fs[0].RuleID != id {
			t.Errorf("%s: %#v", id, fs)
		}
	}
	pem := "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\n-----END RSA " + "PRIVATE KEY-----\n"
	if fs := ScanFile("id_rsa", []byte(pem)); len(fs) != 1 || fs[0].Severity != finding.SeverityCritical {
		t.Fatalf("pem: %#v", fs)
	}
}

func TestVerifyOptInMock(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		switch {
		case strings.Contains(r.Header.Get("Authorization"), "LIVE"):
			io.WriteString(w, "{}")
		case strings.Contains(r.Header.Get("Authorization"), "DOWN"):
			w.WriteHeader(500)
		case strings.Contains(r.Header.Get("Authorization"), "MOVE"):
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		default:
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()
	v := &Verifier{HTTP: srv.Client(), Override: map[string]string{"secret.stripe": srv.URL}}
	mk := func(val string, tier finding.Tier) Match {
		return Match{finding.Finding{RuleID: "secret.stripe", Tier: tier}, val}
	}
	res := v.Verify(context.Background(), []Match{
		mk("LIVE", ""), mk("DEAD", ""), mk("DOWN", ""), mk("MOVE", ""), mk("SKIPPED", finding.TierReview),
		{finding.Finding{RuleID: "secret.entropy"}, "never-sent"},
	})
	if res["LIVE"] != VerifyLive || res["DEAD"] != VerifyInvalid || res["DOWN"] != VerifyUnknown || res["MOVE"] != VerifyUnknown || len(res) != 4 || calls.Load() != 4 {
		t.Fatalf("res=%v calls=%d", res, calls.Load())
	}
}
