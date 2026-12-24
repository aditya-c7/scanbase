package report

import (
	"fmt"
	"strings"

	"github.com/aditya-c7/scanbase/internal/engine"
)

// metaLine summarises the dependency, secret and dataflow facts behind a finding.
func metaLine(f engine.Finding) string {
	var parts []string
	add := func(format string, a ...any) { parts = append(parts, fmt.Sprintf(format, a...)) }
	if len(f.CVEs) > 0 {
		add("%s", strings.Join(f.CVEs, ", "))
	}
	if f.CVSS > 0 {
		add("CVSS %.1f", f.CVSS)
	}
	if f.EPSS != nil {
		add("EPSS %.2f%%", *f.EPSS*100)
	}
	if f.KEV {
		add("CISA KEV")
	}
	if f.Ransomware {
		add("used by ransomware")
	}
	if f.Malicious {
		add("malicious package")
	}
	if len(f.DepPath) > 0 {
		add("path %s", strings.Join(f.DepPath, " > "))
	}
	if f.SecretStatus != "" {
		add("secret %s", f.SecretStatus)
	}
	if f.Verification != "" {
		add("verification %s", f.Verification)
	}
	if e := f.Flow; e != nil {
		flow := e.Analysis
		if e.SourceTrust != "" {
			flow += ", " + e.SourceTrust + " input"
		}
		if e.SourceKind != "" {
			flow += " (" + e.SourceKind + ")"
		}
		if e.CrossFunction {
			flow += ", across functions"
		}
		add("evidence %s", flow)
	}
	return strings.Join(parts, " | ")
}

// metaProperties is the machine readable form of metaLine for SARIF.
func metaProperties(f engine.Finding) map[string]any {
	p := map[string]any{}
	if len(f.CVEs) > 0 {
		p["cves"] = f.CVEs
	}
	if f.CVSS > 0 {
		p["cvss"] = f.CVSS
	}
	if f.EPSS != nil {
		p["epss"] = *f.EPSS
	}
	if f.KEV {
		p["kev"] = true
	}
	if len(f.DepPath) > 0 {
		p["depPath"] = f.DepPath
	}
	if f.Flow != nil {
		p["flow"] = f.Flow
	}
	if len(p) == 0 {
		return nil
	}
	return p
}
