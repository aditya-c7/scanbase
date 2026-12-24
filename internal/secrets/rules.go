package secrets

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/finding"
)

type verdict struct {
	severity   finding.Severity
	confidence finding.Confidence
	review     bool
	note       string
}

type rule struct {
	id, title, cwe string
	re             *regexp.Regexp
	sev            finding.Severity
	minEntropy     float64
	// keywords are lowercase; a line must contain one of them.
	keywords []string
	// context, when set, must appear somewhere in the file (lowercase).
	context string
	// check adjusts the verdict for a match; returning false drops it.
	check func(match string, v *verdict) bool
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

func checksummed(match string, v *verdict) bool {
	if ValidChecksum(match) {
		v.note = "token checksum is valid"
		return true
	}
	v.review, v.confidence = true, finding.ConfidenceLow
	v.note = "token checksum mismatch (likely a placeholder or altered value)"
	return true
}

var reFineExact = re(`^github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}$`)

var rules = []rule{
	{id: "secret.aws-akia", title: "AWS access key ID", cwe: "CWE-798", re: re(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"akia", "asia", "abia", "acca"}},
	{id: "secret.aws-secret", title: "AWS secret access key", cwe: "CWE-798", re: re(`(?i)aws_?secret_?(?:access_?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b`), sev: finding.SeverityCritical, minEntropy: 3.5, keywords: []string{"secret"}},
	{id: "secret.github-pat", title: "GitHub personal access token", cwe: "CWE-798", re: re(`\bghp_[A-Za-z0-9]{36}\b`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"ghp_"}, check: checksummed},
	{id: "secret.github-token", title: "GitHub OAuth, app or refresh token", cwe: "CWE-798", re: re(`\bgh[ousr]_[A-Za-z0-9]{36}\b`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"gho_", "ghu_", "ghs_", "ghr_"}, check: checksummed},
	{id: "secret.github-fine", title: "GitHub fine-grained PAT", cwe: "CWE-798", re: re(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"github_pat_"},
		check: func(m string, v *verdict) bool {
			if !reFineExact.MatchString(m) {
				v.confidence = finding.ConfidenceMedium
				v.note = "unusual length for a fine-grained token"
			}
			return true
		}},
	{id: "secret.npm", title: "npm access token", cwe: "CWE-798", re: re(`\bnpm_[A-Za-z0-9]{36}\b`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"npm_"}, check: checksummed},
	{id: "secret.stripe", title: "Stripe secret key", cwe: "CWE-798", re: re(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"sk_live_", "rk_live_", "sk_test_", "rk_test_"},
		check: func(m string, v *verdict) bool {
			if strings.Contains(m, "_test_") {
				v.review, v.severity, v.note = true, finding.SeverityLow, "Stripe test mode key"
			}
			return true
		}},
	{id: "secret.stripe-webhook", title: "Stripe webhook signing secret", cwe: "CWE-798", re: re(`\bwhsec_[A-Za-z0-9]{32,}\b`), sev: finding.SeverityHigh, minEntropy: 3.0, keywords: []string{"whsec_"}},
	{id: "secret.anthropic", title: "Anthropic API key", cwe: "CWE-798", re: re(`\bsk-ant-[A-Za-z0-9\-_]{20,}`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"sk-ant-"}},
	{id: "secret.openai", title: "OpenAI-style API key", cwe: "CWE-798", re: re(`\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{32,}\b)`), sev: finding.SeverityHigh, minEntropy: 3.2, keywords: []string{"sk-"}},
	{id: "secret.xai", title: "xAI API key", cwe: "CWE-798", re: re(`\bxai-[A-Za-z0-9]{20,}\b`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"xai-"}},
	{id: "secret.slack-token", title: "Slack token", cwe: "CWE-798", re: re(`\b(?:xox[baprs]-(?:\d+-)+[A-Za-z0-9\-]{10,}|xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{32,})`), sev: finding.SeverityHigh, minEntropy: 3.0, keywords: []string{"xox", "xapp-"}},
	{id: "secret.slack-webhook", title: "Slack webhook URL", cwe: "CWE-798", re: re(`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}`), sev: finding.SeverityHigh, keywords: []string{"hooks.slack.com"}},
	{id: "secret.gcp-api-key", title: "Google API key", cwe: "CWE-798", re: re(`\bAIza[0-9A-Za-z_\-]{35}`), sev: finding.SeverityMedium, minEntropy: 3.0, keywords: []string{"aiza"},
		check: func(_ string, v *verdict) bool {
			v.confidence, v.note = finding.ConfidenceMedium, "Firebase web keys are public by design; restrict this key in the Google Cloud console"
			return true
		}},
	{id: "secret.twilio", title: "Twilio API key", cwe: "CWE-798", re: re(`\bSK[0-9a-fA-F]{32}\b`), sev: finding.SeverityHigh, minEntropy: 3.0, keywords: []string{"sk"}, context: "twilio"},
	{id: "secret.sendgrid", title: "SendGrid API key", cwe: "CWE-798", re: re(`\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`), sev: finding.SeverityCritical, keywords: []string{"sg."}},
	{id: "secret.gitlab", title: "GitLab personal access token", cwe: "CWE-798", re: re(`\bglpat-[A-Za-z0-9_\-]{20}`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"glpat-"}},
	{id: "secret.pypi", title: "PyPI upload token", cwe: "CWE-798", re: re(`\bpypi-AgE[A-Za-z0-9_\-]{50,}`), sev: finding.SeverityCritical, keywords: []string{"pypi-"}},
	{id: "secret.supabase", title: "Supabase secret key", cwe: "CWE-798", re: re(`\bsb_secret_[A-Za-z0-9_\-]{20,}`), sev: finding.SeverityCritical, minEntropy: 3.0, keywords: []string{"sb_secret_"}},
	{id: "secret.huggingface", title: "Hugging Face token", cwe: "CWE-798", re: re(`\bhf_[A-Za-z]{34}\b`), sev: finding.SeverityHigh, minEntropy: 3.0, keywords: []string{"hf_"}},
	{id: "secret.digitalocean", title: "DigitalOcean token", cwe: "CWE-798", re: re(`\bdop_v1_[a-f0-9]{64}\b`), sev: finding.SeverityCritical, keywords: []string{"dop_v1_"}},
	{id: "secret.shopify", title: "Shopify access token", cwe: "CWE-798", re: re(`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`), sev: finding.SeverityCritical, keywords: []string{"shp"}},
	{id: "secret.jwt", title: "hard-coded JSON Web Token", cwe: "CWE-798", re: re(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{10,}`), sev: finding.SeverityMedium, keywords: []string{"eyj"}, check: checkJWT},
	{id: "secret.db-url", title: "database URL with embedded password", cwe: "CWE-798", re: re(`(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|rediss?|amqps?|sqlserver)://[^:\s"'/]*:([^@\s"']{3,})@[^\s"'\x60]*`), sev: finding.SeverityHigh, keywords: []string{"://"},
		check: func(m string, v *verdict) bool {
			pass := ""
			if _, rest, ok := strings.Cut(m, "://"); ok {
				cred, _, _ := strings.Cut(rest, "@")
				_, pass, _ = strings.Cut(cred, ":")
			}
			switch strings.ToLower(pass) {
			case "password", "pass", "passwd", "secret", "postgres", "root", "admin", "user", "mysql", "redis", "guest", "****", "*****":
				v.review, v.severity, v.note = true, finding.SeverityLow, "default or placeholder password"
			}
			return true
		}},
}

func checkJWT(m string, v *verdict) bool {
	parts := strings.Split(m, ".")
	decode := func(s string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(s)
		var out map[string]any
		if err != nil || json.Unmarshal(b, &out) != nil {
			return nil
		}
		return out
	}
	head, body := decode(parts[0]), decode(parts[1])
	if head == nil || head["alg"] == nil || body == nil {
		return false
	}
	v.confidence = finding.ConfidenceMedium
	switch body["role"] {
	case "service_role":
		v.severity, v.confidence, v.note = finding.SeverityCritical, finding.ConfidenceHigh, "Supabase service_role key bypasses row level security"
	case "anon":
		v.review, v.severity, v.note = true, finding.SeverityLow, "anonymous role key, public by design"
	}
	if exp, ok := body["exp"].(float64); ok && time.Unix(int64(exp), 0).Before(time.Now()) {
		v.review, v.severity, v.note = true, finding.SeverityLow, "token is expired"
	}
	return true
}
