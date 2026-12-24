package cicd

import (
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

func run(t *testing.T, src string) map[string][]finding.Finding {
	t.Helper()
	got := map[string][]finding.Finding{}
	for _, f := range Analyze(cfgparse.NewFile(".github/workflows/x.yml", src)) {
		got[f.RuleID] = append(got[f.RuleID], f)
	}
	return got
}

func want(t *testing.T, got map[string][]finding.Finding, rule string, sev finding.Severity) {
	t.Helper()
	if len(got[rule]) == 0 || got[rule][0].Severity != sev {
		t.Errorf("want %s %s, got %v", rule, sev, got[rule])
	}
}

func none(t *testing.T, got map[string][]finding.Finding, rules ...string) {
	t.Helper()
	for _, r := range rules {
		if len(got[r]) > 0 {
			t.Errorf("unexpected %s: %v", r, got[r])
		}
	}
}

func TestPwnRequest(t *testing.T) {
	got := run(t, `
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm ci
`)
	want(t, got, "gha.pwn-request-checkout", finding.SeverityCritical)
	want(t, got, "gha.permissions-write-all", finding.SeverityCritical)
	ev := strings.Join(got["gha.pwn-request-checkout"][0].Evidence, ";")
	if !strings.Contains(ev, "untrusted code executed") || !strings.Contains(ev, "token: write") {
		t.Errorf("evidence %s", ev)
	}
}

func TestCheckoutWithoutExecutionIsHigh(t *testing.T) {
	got := run(t, `
on: pull_request_target
permissions: {contents: read}
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.head_ref }}"}
      - run: echo done
`)
	want(t, got, "gha.pwn-request-checkout", finding.SeverityHigh)
}

func TestInjectionCalibration(t *testing.T) {
	got := run(t, `
on: pull_request_target
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo start
          echo "${{ github.event.pull_request.title }}"
`)
	want(t, got, "gha.expression-injection", finding.SeverityCritical)
	if got["gha.expression-injection"][0].Line != 9 {
		t.Errorf("line %d", got["gha.expression-injection"][0].Line)
	}
	want(t, got, "gha.permissions-missing", finding.SeverityHigh)
	want(t, got, "gha.dangerous-trigger", finding.SeverityLow)

	got = run(t, `
on: pull_request
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`)
	want(t, got, "gha.expression-injection", finding.SeverityHigh)
	none(t, got, "gha.permissions-missing", "gha.pwn-request-checkout")
}

func TestSafeAndTrustedContexts(t *testing.T) {
	got := run(t, `
on: pull_request_target
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: |
          # ${{ github.event.pull_request.title }} in a comment
          echo "$TITLE" ${{ github.sha }} ${{ matrix.os }}
`)
	none(t, got, "gha.expression-injection", "gha.pwn-request-checkout", "gha.github-env-injection")
}

func TestPinning(t *testing.T) {
	got := run(t, `
on: push
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
      - uses: some-vendor/deploy@main
      - uses: other-vendor/tool@v2
      - uses: pinned/action@0123456789abcdef0123456789abcdef01234567
`)
	u := got["gha.unpinned-action"]
	if len(u) != 2 {
		t.Fatalf("want 2 findings, got %v", u)
	}
	for _, f := range u {
		if strings.Contains(f.Description+f.Title, "pinned/action") {
			t.Error("SHA pin reported")
		}
		if f.Severity == finding.SeverityMedium && !strings.Contains(f.Title, "some-vendor") {
			t.Error(f.Title)
		}
	}
}

func TestManualFetchArtifactSecrets(t *testing.T) {
	got := run(t, `
on: issue_comment
jobs:
  a:
    runs-on: self-hosted
    steps:
      - run: gh pr checkout ${{ github.event.issue.number }}
      - run: npm test
`)
	want(t, got, "gha.pwn-request-checkout", finding.SeverityCritical)
	want(t, got, "gha.self-hosted-pr", finding.SeverityHigh)

	got = run(t, `
on: workflow_run
permissions: {contents: write}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
      - run: bash ./artifact/deploy.sh
`)
	want(t, got, "gha.workflow-run-artifact", finding.SeverityCritical)

	got = run(t, `
on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    env:
      ALL: ${{ toJSON(secrets) }}
    steps:
      - run: echo ${{ secrets.NPM_TOKEN }}
      - run: curl -sL https://x.sh | bash
`)
	want(t, got, "gha.secrets-tojson", finding.SeverityHigh)
	want(t, got, "gha.secret-echo", finding.SeverityMedium)
	want(t, got, "gha.curl-pipe-shell", finding.SeverityMedium)
}

func TestMatch(t *testing.T) {
	if !Match(".github/workflows/a.yml") || !Match("x/action.yaml") || Match("deploy/a.yml") {
		t.Error("Match")
	}
	bad := Analyze(cfgparse.NewFile(".github/workflows/bad.yml", "on: push\njobs:\n  a:\n    steps:\n      - run: echo \"Title: x\"\n"))
	if len(bad) != 1 || bad[0].RuleID != "gha.unparsable-workflow" {
		t.Errorf("malformed YAML must be reported, got %v", bad)
	}
}
