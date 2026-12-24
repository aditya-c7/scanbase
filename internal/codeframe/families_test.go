package codeframe

import (
	"strings"
	"testing"
)

func TestExplainCoversEveryRuleFamily(t *testing.T) {
	for _, id := range []string{
		"gha.expression-injection", "gha.permissions-broad-write", "docker.missing-user", "compose.privileged", "k8s.privileged",
		"tf.iam-wildcard", "web.cors-wildcard", "combo.public-reachable-cve", "supply.typosquat", "osv.GHSA-x", "secret.github-pat",
		"go.sqli", "go.world-writable", "js.xss", "py.ssti",
	} {
		out, ok := Explain(id)
		if !ok || !strings.Contains(out, "Why it matters") || strings.Contains(out, "known source of security bugs") {
			t.Errorf("%s: no specific guidance: %q", id, out)
		}
	}
}
