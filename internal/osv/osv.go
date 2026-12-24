package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aditya-c7/faultline/internal/finding"
)

const defaultEndpoint = "https://api.osv.dev/v1/querybatch"

// Package is a parsed dependency.
type Package struct {
	Name       string
	Version    string
	Ecosystem  string
	File       string
	Dev        bool
	Resolved   bool
	Unresolved bool
	Lockfile   string
}

// Manifest is a parsed dependency file.
type Manifest struct {
	Path    string
	Rel     string
	Content []byte
	Lines   []string
}

// Client queries OSV.dev.
type Client struct {
	HTTP     *http.Client
	Endpoint string
}

// NewClient returns a client with a hard timeout.
func NewClient() *Client {
	return &Client{
		HTTP:     &http.Client{Timeout: 8 * time.Second},
		Endpoint: defaultEndpoint,
	}
}

type queryBatchReq struct {
	Queries []query `json:"queries"`
}

type query struct {
	Package pkg    `json:"package"`
	Version string `json:"version,omitempty"`
}

type pkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type queryBatchResp struct {
	Results []struct {
		Vulns []vulnRecord `json:"vulns"`
	} `json:"results"`
}

type vulnRecord struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Aliases  []string `json:"aliases"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// ParseManifests finds packages from common lock/manifest files under root files.
func ParseManifests(files []Manifest) []Package {
	pkgs, _ := ResolvePackages(files)
	return pkgs
}

func parseGoMod(f Manifest) []Package {
	var out []Package
	inRequire := false
	for _, line := range f.Lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "require (") {
			inRequire = true
			continue
		}
		if inRequire && trim == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(trim, "require ") {
			trim = strings.TrimPrefix(trim, "require ")
		} else if !inRequire {
			continue
		}
		if trim == "" || strings.HasPrefix(trim, "//") {
			continue
		}
		fields := strings.Fields(trim)
		if len(fields) < 2 {
			continue
		}
		ver := strings.TrimPrefix(fields[1], "v")
		out = append(out, Package{Name: fields[0], Version: fields[1], Ecosystem: "Go", File: f.Rel})
		_ = ver
	}
	return out
}

func parsePackageJSON(f Manifest) []Package {
	var raw struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(f.Content, &raw); err != nil {
		return nil
	}
	var out []Package
	add := func(m map[string]string) {
		for name, ver := range m {
			ver = strings.TrimLeft(ver, "^~>=< ")
			out = append(out, Package{Name: name, Version: ver, Ecosystem: "npm", File: f.Rel})
		}
	}
	add(raw.Dependencies)
	add(raw.DevDependencies)
	return out
}

func parseRequirements(f Manifest) []Package {
	var out []Package
	for _, line := range f.Lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		name, ver := trim, ""
		for _, sep := range []string{"==", ">=", "<=", "~=", "!="} {
			if i := strings.Index(trim, sep); i >= 0 {
				name = strings.TrimSpace(trim[:i])
				ver = strings.TrimSpace(trim[i+len(sep):])
				break
			}
		}
		out = append(out, Package{Name: name, Version: ver, Ecosystem: "PyPI", File: f.Rel})
	}
	return out
}

// Audit queries OSV and returns findings. Offline/timeout yields a single info-like low finding? Spec: graceful fallback — return no vulns plus error.
func (c *Client) Audit(ctx context.Context, pkgs []Package) ([]finding.Finding, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 8 * time.Second}
	}
	if c.Endpoint == "" {
		c.Endpoint = defaultEndpoint
	}
	var findings []finding.Finding
	const batch = 100
	for i := 0; i < len(pkgs); i += batch {
		end := i + batch
		if end > len(pkgs) {
			end = len(pkgs)
		}
		chunk := pkgs[i:end]
		reqBody := queryBatchReq{}
		for _, p := range chunk {
			reqBody.Queries = append(reqBody.Queries, query{
				Package: pkg{Name: p.Name, Ecosystem: p.Ecosystem},
				Version: p.Version,
			})
		}
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return findings, err
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(payload))
		if err != nil {
			return findings, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		resp, err := c.HTTP.Do(httpReq)
		if err != nil {
			return findings, fmt.Errorf("osv query failed (offline?): %w", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return findings, err
		}
		if resp.StatusCode >= 300 {
			return findings, fmt.Errorf("osv status %d", resp.StatusCode)
		}
		var parsed queryBatchResp
		if err := json.Unmarshal(body, &parsed); err != nil {
			return findings, err
		}
		cache := map[string]vulnRecord{}
		for qi, res := range parsed.Results {
			if qi >= len(chunk) {
				break
			}
			p := chunk[qi]
			grouped := map[string]vulnRecord{}
			for _, v := range res.Vulns {
				full := v
				if len(v.Severity) == 0 && v.DatabaseSpecific.Severity == "" {
					if hydrated, ok := c.hydrate(ctx, v.ID, cache); ok {
						full = hydrated
					}
				}
				key := canonicalVuln(full)
				if prev, ok := grouped[key]; ok {
					full = mergeVuln(prev, full)
				}
				grouped[key] = full
			}
			for _, v := range grouped {
				findings = append(findings, vulnFinding(p, v))
			}
		}
	}
	return findings, nil
}

func (c *Client) hydrate(ctx context.Context, id string, cache map[string]vulnRecord) (vulnRecord, bool) {
	if v, ok := cache[id]; ok {
		return v, true
	}
	base := strings.TrimSuffix(c.Endpoint, "/querybatch")
	base = strings.TrimSuffix(base, "/")
	if !strings.Contains(base, "osv.dev") && !strings.HasSuffix(c.Endpoint, "/querybatch") {
		// tests point Endpoint at a mock querybatch; skip hydration when the mock has no vuln route
		if !strings.Contains(c.Endpoint, "/v1/") {
			return vulnRecord{}, false
		}
	}
	url := base + "/vulns/" + id
	if strings.HasSuffix(c.Endpoint, "/querybatch") {
		url = strings.TrimSuffix(c.Endpoint, "/querybatch") + "/vulns/" + id
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return vulnRecord{}, false
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return vulnRecord{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return vulnRecord{}, false
	}
	var v vulnRecord
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return vulnRecord{}, false
	}
	cache[id] = v
	return v, true
}

func canonicalVuln(v vulnRecord) string {
	for _, a := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return v.ID
}

func mergeVuln(a, b vulnRecord) vulnRecord {
	if a.Summary == "" {
		a.Summary = b.Summary
	}
	a.Aliases = append(a.Aliases, b.ID)
	a.Aliases = append(a.Aliases, b.Aliases...)
	if len(a.Severity) == 0 {
		a.Severity = b.Severity
	}
	if a.DatabaseSpecific.Severity == "" {
		a.DatabaseSpecific = b.DatabaseSpecific
	}
	if len(a.Affected) == 0 {
		a.Affected = b.Affected
	}
	return a
}

func fixedVersion(v vulnRecord) string {
	for _, aff := range v.Affected {
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed != "" {
					return ev.Fixed
				}
			}
		}
	}
	return ""
}

func vulnFinding(p Package, v vulnRecord) finding.Finding {
	id := canonicalVuln(v)
	sev := finding.SeverityMedium
	evidence := []string{"osv id " + v.ID}
	scored := false
	for _, s := range v.Severity {
		if score, ok := BaseScore(s.Score); ok {
			sev = SeverityFromCVSS(score)
			evidence = append(evidence, "CVSS "+s.Type+" base score "+trimScore(score))
			scored = true
			break
		}
	}
	if !scored {
		if mapped, ok := SeverityFromDatabase(v.DatabaseSpecific.Severity); ok {
			sev = mapped
			evidence = append(evidence, "database_specific.severity "+v.DatabaseSpecific.Severity)
			scored = true
		}
	}
	if !scored {
		evidence = append(evidence, "severity unavailable from OSV; defaulted to medium rather than assuming high")
	}
	if p.Unresolved {
		evidence = append(evidence, "unresolved manifest range")
	}
	if p.Lockfile != "" {
		evidence = append(evidence, "resolved from "+p.Lockfile)
	}
	fixed := fixedVersion(v)
	rem := "Upgrade " + p.Name + " to a patched version listed in " + id + "."
	if fixed != "" {
		rem = "Upgrade " + p.Name + " to " + fixed + " or later."
		evidence = append(evidence, "fixed in "+fixed)
	}
	reach := finding.ReachPotentially
	if p.Dev {
		reach = finding.ReachDevOnly
		evidence = append(evidence, "devDependency")
	}
	aliases := []string{v.ID}
	aliases = append(aliases, v.Aliases...)
	return finding.Finding{
		RuleID:       "osv." + id,
		Title:        p.Name + "@" + p.Version + " " + id,
		Description:  v.Summary,
		Severity:     sev,
		Confidence:   finding.ConfidenceHigh,
		Category:     finding.CatDependency,
		CWE:          "CWE-1395",
		File:         p.File,
		Line:         1,
		Snippet:      p.Name + " " + p.Version,
		Remediation:  rem,
		Evidence:     append(evidence, "aliases: "+strings.Join(uniq(aliases), ", ")),
		Reachability: reach,
		Dev:          p.Dev,
		FixDiff:      fixed,
	}
}

func trimScore(score float64) string {
	b, _ := json.Marshal(score)
	return string(b)
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// ParseGoModFile is a helper for tests.
func ParseGoModFile(path string) ([]Package, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseGoMod(Manifest{Path: path, Rel: path, Content: data, Lines: finding.Lines(data)}), nil
}
