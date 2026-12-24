package secrets

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Verification results.
const (
	VerifyLive        = "live"
	VerifyInvalid     = "invalid"
	VerifyUnknown     = "unknown"
	VerifyUnsupported = "unsupported"
)

const (
	verifyMax  = 50
	verifyJobs = 4
)

type endpoint struct {
	method, url string
	header      func(h http.Header, token string)
	// okBody marks APIs that answer 200 with {"ok": false} for bad tokens.
	okBody bool
}

func bearer(h http.Header, t string) { h.Set("Authorization", "Bearer "+t) }

// Only read-only identity or listing endpoints.
var endpoints = map[string]endpoint{
	"secret.github-pat":   {method: "GET", url: "https://api.github.com/user", header: bearer},
	"secret.github-fine":  {method: "GET", url: "https://api.github.com/user", header: bearer},
	"secret.github-token": {method: "GET", url: "https://api.github.com/rate_limit", header: bearer},
	"secret.gitlab":       {method: "GET", url: "https://gitlab.com/api/v4/user", header: func(h http.Header, t string) { h.Set("PRIVATE-TOKEN", t) }},
	"secret.slack-token":  {method: "POST", url: "https://slack.com/api/auth.test", header: bearer, okBody: true},
	"secret.stripe":       {method: "GET", url: "https://api.stripe.com/v1/balance", header: bearer},
	"secret.openai":       {method: "GET", url: "https://api.openai.com/v1/models", header: bearer},
	"secret.anthropic": {method: "GET", url: "https://api.anthropic.com/v1/models", header: func(h http.Header, t string) {
		h.Set("x-api-key", t)
		h.Set("anthropic-version", "2023-06-01")
	}},
	"secret.npm":          {method: "GET", url: "https://registry.npmjs.org/-/whoami", header: bearer},
	"secret.sendgrid":     {method: "GET", url: "https://api.sendgrid.com/v3/scopes", header: bearer},
	"secret.huggingface":  {method: "GET", url: "https://huggingface.co/api/whoami-v2", header: bearer},
	"secret.digitalocean": {method: "GET", url: "https://api.digitalocean.com/v2/account", header: bearer},
}

// Verifier checks whether found credentials still work. It is only used when
// the user passes --verify-secrets.
type Verifier struct {
	HTTP *http.Client
	// Override replaces endpoint URLs by rule id (tests).
	Override map[string]string
}

// NewVerifier returns a verifier with a short timeout that never follows redirects.
func NewVerifier() *Verifier {
	return &Verifier{HTTP: &http.Client{Timeout: 5 * time.Second}}
}

func (v *Verifier) client() http.Client {
	c := http.Client{Timeout: 5 * time.Second}
	if v.HTTP != nil {
		c = *v.HTTP
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func (v *Verifier) check(ctx context.Context, c *http.Client, rule, token string) string {
	ep, ok := endpoints[rule]
	if !ok {
		return VerifyUnsupported
	}
	url := ep.url
	if u, ok := v.Override[rule]; ok {
		url = u
	}
	req, err := http.NewRequestWithContext(ctx, ep.method, url, nil)
	if err != nil {
		return VerifyUnknown
	}
	ep.header(req.Header, token)
	req.Header.Set("User-Agent", "scanbase-verify")
	resp, err := c.Do(req)
	if err != nil {
		return VerifyUnknown
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return VerifyInvalid
	case resp.StatusCode != http.StatusOK:
		return VerifyUnknown
	case ep.okBody:
		var body struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&body) != nil {
			return VerifyUnknown
		}
		if body.OK {
			return VerifyLive
		}
		switch body.Error {
		case "invalid_auth", "token_revoked", "token_expired", "account_inactive":
			return VerifyInvalid
		}
		return VerifyUnknown
	}
	return VerifyLive
}

// Verify checks the matches that passed their validators and returns results
// keyed by secret value. Placeholders, test fixtures and entropy guesses are
// never sent anywhere.
func (v *Verifier) Verify(ctx context.Context, ms []Match) map[string]string {
	type job struct{ rule, value string }
	var jobs []job
	seen := map[string]bool{}
	for _, m := range ms {
		rule := baseRule(m.Finding.RuleID)
		if _, ok := endpoints[rule]; !ok || seen[m.Value] {
			continue
		}
		if m.Finding.Tier == finding.TierReview || m.Finding.Tier == finding.TierSuppressed {
			continue
		}
		seen[m.Value] = true
		jobs = append(jobs, job{rule, m.Value})
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].rule+jobs[i].value < jobs[j].rule+jobs[j].value })
	if len(jobs) > verifyMax {
		jobs = jobs[:verifyMax]
	}
	out := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, verifyJobs)
	c := v.client()
	for _, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := v.check(ctx, &c, j.rule, j.value)
			mu.Lock()
			out[j.value] = res
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func baseRule(id string) string {
	const hist = "secret.history."
	if len(id) > len(hist) && id[:len(hist)] == hist {
		return "secret." + id[len(hist):]
	}
	return id
}

// Apply records a verification result on a finding.
func Apply(f *finding.Finding, result string) {
	switch result {
	case VerifyLive:
		f.Verification = result
		f.Severity, f.Confidence = finding.SeverityCritical, finding.ConfidenceHigh
		f.Evidence = append(f.Evidence, "verified live against the provider")
	case VerifyInvalid:
		f.Verification = result
		f.Tier, f.Confidence = finding.TierReview, finding.ConfidenceLow
		f.Evidence = append(f.Evidence, "provider rejected the credential (revoked or invalid)")
	case VerifyUnknown:
		f.Verification = result
		f.Evidence = append(f.Evidence, "verification inconclusive")
	}
}
