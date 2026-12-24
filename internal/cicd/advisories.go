package cicd

import (
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/osv"
)

// Dated offline snapshot of compromised GitHub Actions. SHAs are taken from
// the published advisories; tags are compared locally because OSV version
// queries have missed action tags.
type actionAdvisory struct {
	Action   string
	ID       string
	BadSHAs  []string
	Below    string // versions strictly below this are affected; empty means tags listed in Tags
	Tags     []string
	SafePref string // v-prefixed restored tags are safe when set
}

var actionAdvisories = []actionAdvisory{
	{
		Action: "aquasecurity/trivy-action", ID: "GHSA-69fq-xp46-6x23",
		Below: "0.35.0", SafePref: "v",
	},
	{
		Action: "aquasecurity/setup-trivy", ID: "GHSA-69fq-xp46-6x23",
		Below: "0.2.6",
	},
	{
		Action: "tj-actions/changed-files", ID: "CVE-2025-30066",
		BadSHAs: []string{"0e58ed8671d6b60d0890c21b07f8835ace038e67"},
		Below:   "46.0.0",
	},
	{
		Action: "reviewdog/action-setup", ID: "CVE-2025-30154",
		BadSHAs: []string{"f0d342d24037bb11d26b9bd8496e0808ba32e9ec"},
		Tags:    []string{"v1"},
	},
}

func matchActionAdvisory(uses string) (actionAdvisory, string, bool) {
	action, ref, ok := strings.Cut(uses, "@")
	if !ok {
		return actionAdvisory{}, "", false
	}
	action = strings.ToLower(action)
	if i := strings.IndexByte(action, '/'); i >= 0 {
		// owner/name[/path]
		parts := strings.Split(action, "/")
		if len(parts) >= 2 {
			action = parts[0] + "/" + parts[1]
		}
	}
	for _, a := range actionAdvisories {
		if a.Action != action {
			continue
		}
		refLower := strings.ToLower(ref)
		for _, sha := range a.BadSHAs {
			if refLower == sha || strings.HasPrefix(sha, refLower) && len(refLower) >= 7 {
				return a, "bad SHA " + ref, true
			}
		}
		if reSHA.MatchString(ref) {
			return actionAdvisory{}, "", false
		}
		if a.SafePref != "" && strings.HasPrefix(refLower, a.SafePref) {
			return actionAdvisory{}, "", false
		}
		ver := strings.TrimPrefix(refLower, "v")
		if a.Below != "" && looksVersion(ver) && osv.CompareVersions(ver, a.Below) < 0 {
			return a, "affected tag " + ref, true
		}
		for _, t := range a.Tags {
			if strings.EqualFold(ref, t) {
				return a, "affected tag " + ref, true
			}
		}
		// Floating major tags such as v45 for tj-actions.
		if a.Below != "" && looksVersion(strings.TrimPrefix(ver, "v")) {
			continue
		}
		if a.Action == "tj-actions/changed-files" && (refLower == "v45" || strings.HasPrefix(refLower, "v45.") || refLower == "45") {
			return a, "affected tag " + ref, true
		}
	}
	return actionAdvisory{}, "", false
}

func looksVersion(v string) bool {
	if v == "" {
		return false
	}
	for _, c := range v {
		if c >= '0' && c <= '9' || c == '.' {
			continue
		}
		return false
	}
	return strings.Contains(v, ".") || len(v) > 0
}

func (w *workflow) compromised(uses string, line int, job string) bool {
	adv, why, ok := matchActionAdvisory(uses)
	if !ok {
		return false
	}
	sev := finding.SeverityHigh
	if strings.Contains(why, "SHA") {
		sev = finding.SeverityCritical
	}
	w.add(line, job, "gha.known-compromised-action", sev, finding.ConfidenceHigh, "CWE-506",
		"Workflow uses a compromised GitHub Action", uses+" matches "+adv.ID+" ("+why+").",
		"Pin to a verified commit SHA of a fixed release.")
	w.out[len(w.out)-1].Evidence = append(w.out[len(w.out)-1].Evidence, adv.ID, why)
	return true
}
