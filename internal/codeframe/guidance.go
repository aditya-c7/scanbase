package codeframe

import (
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Guidance explains a class of rule in plain language.
type Guidance struct {
	Why     string
	Fix     string
	Example string
}

var byRule = map[string]Guidance{
	"go.tls-skip-verify":         {"Certificate checks are off, so anyone on the network path can impersonate the server and read or change traffic.", "Remove InsecureSkipVerify or set it to false. Add a private CA to RootCAs if you use self-signed certificates.", "tls.Config{MinVersion: tls.VersionTLS12}"},
	"go.insecure-cookie":         {"A cookie without HttpOnly, Secure and SameSite can be read by scripts, sent over plain HTTP or attached to cross-site requests.", "Set HttpOnly, Secure and SameSite on the cookie.", "&http.Cookie{Name: \"sid\", Value: v, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}"},
	"docker.missing-user":        {"The container runs as root, so a bug in the app gives the attacker root inside the container.", "Switch to a non-root user before CMD or ENTRYPOINT.", "USER 65532:65532"},
	"docker.user-root":           {"The container runs as root, so a bug in the app gives the attacker root inside the container.", "Switch to a non-root user before CMD or ENTRYPOINT.", "USER 65532:65532"},
	"gha.expression-injection":   {"Text controlled by an outsider is pasted into a script before it runs, so its author can execute commands in your pipeline.", "Pass the value through env and use the quoted shell variable.", "env:\n  TITLE: ${{ github.event.issue.title }}\nrun: echo \"$TITLE\""},
	"gha.github-env-injection":   {"Untrusted text written to the workflow environment can set variables that later steps trust.", "Validate the value against an allow-list before writing it to GITHUB_ENV or GITHUB_OUTPUT.", ""},
	"gha.pwn-request-checkout":   {"A privileged workflow runs code from a pull request, which hands outsiders your token and secrets.", "Use the pull_request trigger, or keep untrusted code out of the privileged job.", ""},
	"gha.unpinned-action":        {"A tag or branch can be moved, so the publisher or an attacker can change what your pipeline runs.", "Pin the action to a full commit SHA with a version comment.", ""},
	"gha.curl-pipe-shell":        {"A downloaded script runs with the job token and secrets without any integrity check.", "Download the file, verify a checksum, then run it.", ""},
	"gha.permissions-missing":    {"Without a permissions block the workflow token inherits the repository default, which can be read and write.", "Add a top-level permissions block and grant extra scopes per job.", "permissions:\n  contents: read"},
	"docker.latest-tag":          {"An unpinned base image can change between builds and pull in code you never reviewed.", "Pin a version tag or a digest.", "FROM alpine:3.21"},
	"docker.remote-pipe-shell":   {"A remote script is executed during the build without any integrity check.", "Pin the version and verify a checksum or signature before running it.", ""},
	"web.target-blank":           {"A page opened in a new tab can reach back into your page through window.opener in older browsers.", "Add rel=\"noopener noreferrer\".", "<a href=\"...\" target=\"_blank\" rel=\"noopener noreferrer\">"},
	"web.webhook-no-verify":      {"Anyone who finds the URL can send fake events, such as a paid order.", "Verify the provider signature on the raw request body before acting.", ""},
	"web.webhook-unsafe-compare": {"A plain string comparison leaks timing that can help forge a signature.", "Compare signatures with a constant-time function.", "hmac.Equal(got, want)"},
	"go.world-writable":          {"Any local user can change the file, including data or code your program later trusts.", "Use 0o600 or 0o644 for files and 0o700 or 0o755 for directories.", "os.WriteFile(p, data, 0o600)"},
	"go.mutex-copy":              {"A copied mutex no longer protects the original data.", "Pass the struct that holds the mutex by pointer.", ""},
	"go.defer-in-loop":           {"Deferred calls run only when the function returns, so resources pile up inside the loop.", "Move the loop body into a function, or close explicitly.", ""},
	"go.time-after-loop":         {"Each iteration creates a new timer, which wastes memory in busy loops on older Go versions.", "Create one timer or ticker and reuse it.", ""},
	"js.prototype-pollution":     {"Attacker keys such as __proto__ can change the behaviour of every object in the process.", "Reject dangerous keys or use a Map or an object without a prototype.", "const safe = Object.create(null)"},
	"js.nosql-injection":         {"Request objects passed into a database query can inject operators and bypass checks.", "Validate types and pass only expected scalar values.", "findOne({ user: String(req.body.user) })"},
	"js.weak-password-hash":      {"Fast hashes let stolen password databases be cracked quickly.", "Use argon2id, scrypt or bcrypt.", ""},
	"py.weak-password-hash":      {"Fast hashes let stolen password databases be cracked quickly.", "Use argon2, scrypt or bcrypt.", ""},
	"py.ssti":                    {"Input used as a template can execute code on the server.", "Keep templates fixed and pass input as variables.", "render_template_string(\"Hi {{ name }}\", name=name)"},
}

var byPrefix = []struct {
	prefix string
	g      Guidance
}{
	{"secret.", Guidance{"Anyone who can read the repository or its history can use this credential.", "Revoke and rotate the credential first, then remove it from code and load it from a secret manager or environment variable.", "key := os.Getenv(\"API_KEY\")"}},
	{"osv.", Guidance{"A dependency version in use has a published vulnerability.", "Upgrade to a fixed version with your package manager and commit the updated lockfile.", "go get module@fixed && go mod tidy"}},
	{"supply.", Guidance{"The dependency setup lets code you did not review reach your build.", "Pin versions, commit lockfiles and review install scripts and non-registry sources.", "npm ci --ignore-scripts"}},
	{"combo.", Guidance{"Several weaknesses line up into one attack path that is worse than any of them alone.", "Fix any one link to break the chain, starting with the exposed entry point.", ""}},
	{"docker.", Guidance{"The image build or runtime configuration widens the impact of a compromise.", "Harden the Dockerfile: pinned base image, non-root user, no secrets and no piped installers.", ""}},
	{"k8s.", Guidance{"The workload has more privilege than it needs.", "Drop privileged mode and privilege escalation and run as non-root.", "securityContext:\n  allowPrivilegeEscalation: false\n  runAsNonRoot: true"}},
	{"gha.", Guidance{"The workflow gives outsiders or third-party code more reach than the job needs.", "Use least-privilege permissions, pin actions to a commit SHA and keep untrusted input out of scripts.", ""}},
	{"compose.", Guidance{"The service definition exposes or over-privileges a container.", "Bind ports to 127.0.0.1, drop privileged settings and host mounts, and keep secrets out of the file.", ""}},
	{"tf.", Guidance{"The infrastructure definition would create a resource that is exposed or unprotected.", "Restrict network and identity access, enable encryption and keep secrets in a secret manager.", ""}},
	{"web.", Guidance{"A web application setting weakens protection for your users or data.", "Restrict origins, harden cookies, disable debug features in production and verify inbound requests.", ""}},
}

var byCategory = map[finding.Category]Guidance{
	finding.CatSQLi:        {"Input joined into SQL lets an attacker rewrite the query and read or destroy data.", "Use placeholders and pass values as query arguments.", "db.Query(\"SELECT * FROM users WHERE name = ?\", name)"},
	finding.CatCMDi:        {"Input reaching a command or evaluator lets an attacker run code on your server.", "Avoid the shell. Pass a fixed program and separate, validated arguments.", "exec.Command(\"ping\", \"-c\", \"1\", host)"},
	finding.CatPath:        {"A crafted path can read or overwrite files outside the intended directory.", "Resolve the path and check it stays inside the allowed directory.", "if !filepath.IsLocal(name) { return errBadPath }"},
	finding.CatSSRF:        {"The server can be made to call internal services or cloud metadata endpoints.", "Allow only known hosts and block private address ranges.", ""},
	finding.CatXSS:         {"Input rendered as HTML runs attacker scripts in your users' browsers.", "Escape output for its context and avoid raw HTML sinks.", "template.HTMLEscapeString(name)"},
	finding.CatRedirect:    {"Attackers can use your domain to send users to a phishing site.", "Redirect only to relative paths or an allow-list.", ""},
	finding.CatCrypto:      {"Weak or misconfigured cryptography can be broken or bypassed.", "Use current primitives: TLS 1.2+, crypto/rand, bcrypt or argon2 for passwords.", ""},
	finding.CatJWT:         {"Forged or unverified tokens let an attacker sign in as anyone.", "Verify the signature, pin the algorithm and load keys from a secret store.", ""},
	finding.CatCookie:      {"Session cookies can be stolen or replayed.", "Set HttpOnly, Secure and SameSite.", ""},
	finding.CatDoS:         {"A slow or hostile client can tie up the service.", "Set timeouts and size limits.", "http.Server{ReadHeaderTimeout: 5 * time.Second}"},
	finding.CatLeak:        {"Leaked goroutines, handles or contexts slowly exhaust the process.", "Close and cancel every resource on all paths.", "ctx, cancel := context.WithTimeout(ctx, d)\ndefer cancel()"},
	finding.CatConcurrency: {"Unsafe sharing between goroutines causes races that are hard to reproduce.", "Guard shared state and pass locks by pointer.", ""},
	finding.CatError:       {"An ignored error hides failures and can leave data half written.", "Check the error and handle or return it.", ""},
	finding.CatDependency:  {"A dependency in use has a known weakness.", "Upgrade to a fixed version and commit the lockfile.", ""},
}

// Lookup returns guidance for a rule, by exact id, prefix, then category.
func Lookup(ruleID string, cat finding.Category) Guidance {
	if g, ok := byRule[ruleID]; ok {
		return g
	}
	for _, p := range byPrefix {
		if strings.HasPrefix(ruleID, p.prefix) {
			return p.g
		}
	}
	if cat == "" {
		cat = categoryOf(ruleID)
	}
	if g, ok := byCategory[cat]; ok {
		return g
	}
	for _, l := range []string{"go.", "js.", "ts.", "py."} {
		if strings.HasPrefix(ruleID, l) {
			return Guidance{Why: "The code uses a construct that commonly leads to security or reliability bugs.", Fix: "Review the highlighted line and follow the remediation shown with the finding."}
		}
	}
	return Guidance{Why: "This pattern is a known source of security bugs.", Fix: "Review the highlighted code and validate or remove the risky behaviour."}
}

func categoryOf(rule string) finding.Category {
	for _, m := range []struct {
		sub string
		c   finding.Category
	}{
		{"sql", finding.CatSQLi}, {"cmdi", finding.CatCMDi}, {"eval", finding.CatCMDi}, {"exec", finding.CatCMDi}, {"shell", finding.CatCMDi},
		{"child-process", finding.CatCMDi}, {"new-function", finding.CatCMDi}, {"pickle", finding.CatCMDi}, {"yaml-load", finding.CatCMDi},
		{"xss", finding.CatXSS}, {"html", finding.CatXSS}, {"ssrf", finding.CatSSRF}, {"path", finding.CatPath}, {"redirect", finding.CatRedirect},
		{"jwt", finding.CatJWT}, {"cookie", finding.CatCookie}, {"tls", finding.CatCrypto}, {"crypto", finding.CatCrypto}, {"rand", finding.CatCrypto},
		{"timeout", finding.CatDoS}, {"slowloris", finding.CatDoS}, {"leak", finding.CatLeak}, {"unchecked", finding.CatError},
	} {
		if strings.Contains(rule, m.sub) {
			return m.c
		}
	}
	return ""
}

// Why returns the "why it matters" text for a finding.
func Why(f finding.Finding) string { return Lookup(f.RuleID, f.Category).Why }

// HowToFix returns the finding's remediation or the rule guidance.
func HowToFix(f finding.Finding) string {
	if f.Remediation != "" {
		return f.Remediation
	}
	return Lookup(f.RuleID, f.Category).Fix
}

var ruleFamilies = []string{"go.", "js.", "ts.", "py.", "web.", "docker.", "compose.", "k8s.", "tf.", "gha.", "secret.", "supply.", "combo.", "osv."}

// Explain returns the long-form description of a rule, or false for an unknown rule family.
func Explain(ruleID string) (string, bool) {
	known := false
	for _, p := range ruleFamilies {
		known = known || (strings.HasPrefix(ruleID, p) && len(ruleID) > len(p))
	}
	if !known {
		return "", false
	}
	g := Lookup(ruleID, "")
	var b strings.Builder
	b.WriteString(Clean(ruleID) + "\n")
	if _, ok := byRule[ruleID]; !ok {
		b.WriteString("\nNo rule-specific notes. This is general guidance for this kind of rule.\n")
	}
	b.WriteString("\nWhy it matters\n  " + wrap(g.Why, 78, "  ") + "\n\nHow to fix\n  " + wrap(g.Fix, 78, "  ") + "\n")
	if g.Example != "" {
		b.WriteString("\nExample\n  " + strings.ReplaceAll(g.Example, "\n", "\n  ") + "\n")
	}
	b.WriteString("\nSuppress one line (with a reason)\n  scanbase-ignore " + Clean(ruleID) + " -- why this is safe\n")
	return b.String(), true
}
