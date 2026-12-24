package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aditya-c7/scanbase/internal/finding"
)

const defaultEndpoint = "https://api.osv.dev/v1/querybatch"

const (
	batchSize   = 100
	maxPages    = 20
	hydrateJobs = 8
)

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

	LockDir          string
	InstallName      string // name used by imports when it differs (npm aliases)
	InstallPath      string // node_modules path when known
	Optional, Peer   bool
	Direct           bool
	Platform         bool // restricted to an os or cpu
	Local            bool // workspace or path dependency
	HasInstallScript bool
	ResolvedURL      string
	Integrity        string
	Deps             []string // "name@version" keys of dependencies
}

// Key identifies a package inside one inventory.
func (p Package) Key() string { return p.Name + "@" + p.Version }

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
	// CacheDir, when set, stores advisories and query results for reuse and offline runs.
	CacheDir string
	Offline  bool
	// CacheMiss is set when a query failed and no cached result was available.
	CacheMiss bool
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
	Package   pkg    `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`
}

type pkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type queryBatchResp struct {
	Results []queryResult `json:"results"`
}

type queryResult struct {
	Vulns         []vulnRecord `json:"vulns"`
	NextPageToken string       `json:"next_page_token,omitempty"`
}

type severityEntry struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type affected struct {
	Package pkg `json:"package"`
	Ranges  []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced string `json:"introduced,omitempty"`
			Fixed      string `json:"fixed,omitempty"`
		} `json:"events"`
	} `json:"ranges"`
	EcosystemSpecific struct {
		Imports []struct {
			Path string `json:"path"`
		} `json:"imports,omitempty"`
	} `json:"ecosystem_specific"`
}

type vulnRecord struct {
	ID               string          `json:"id"`
	Modified         string          `json:"modified,omitempty"`
	Withdrawn        string          `json:"withdrawn,omitempty"`
	Summary          string          `json:"summary"`
	Aliases          []string        `json:"aliases"`
	Severity         []severityEntry `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []affected `json:"affected"`
}

func (v vulnRecord) hasDetail() bool {
	return v.Summary != "" || len(v.Severity) > 0 || len(v.Affected) > 0 || v.DatabaseSpecific.Severity != ""
}

// ParseManifests finds packages from common lock/manifest files under root files.
func ParseManifests(files []Manifest) []Package {
	pkgs, _ := ResolvePackages(files)
	return pkgs
}

func queryFor(p Package) query {
	ver := p.Version
	if p.Ecosystem == "Go" {
		ver = strings.TrimSuffix(strings.TrimPrefix(ver, "v"), "+incompatible")
	}
	return query{Package: pkg{Name: p.Name, Ecosystem: p.Ecosystem}, Version: ver}
}

func (c *Client) defaults() {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 8 * time.Second}
	}
	if c.Endpoint == "" {
		c.Endpoint = defaultEndpoint
	}
}

// Audit queries OSV and returns findings. When the network fails, cached
// results are used and the error is returned alongside them.
func (c *Client) Audit(ctx context.Context, pkgs []Package) ([]finding.Finding, error) {
	c.defaults()
	var queries []query
	seen := map[string]bool{}
	for _, p := range pkgs {
		q := queryFor(p)
		k := qkey(q)
		if p.Version == "" || seen[k] {
			continue
		}
		seen[k] = true
		queries = append(queries, q)
	}
	if len(queries) == 0 {
		return nil, nil
	}
	c.CacheMiss = false
	results, qerr := c.queryAll(ctx, queries)

	want := map[string]vulnRecord{}
	for _, vs := range results {
		for _, v := range vs {
			if cur, ok := want[v.ID]; !ok || (!cur.hasDetail() && v.hasDetail()) {
				want[v.ID] = v
			}
		}
	}
	records, missing := c.hydrateAll(ctx, want)
	if missing > 0 && qerr == nil {
		qerr = fmt.Errorf("osv: details unavailable for %d advisories", missing)
	}

	var findings []finding.Finding
	done := map[string]bool{}
	for _, p := range pkgs {
		vs := results[qkey(queryFor(p))]
		pk := p.File + "|" + p.Key()
		if len(vs) == 0 || done[pk] {
			continue
		}
		done[pk] = true
		ids := make([]string, 0, len(vs))
		for _, v := range vs {
			ids = append(ids, v.ID)
		}
		sort.Strings(ids)
		grouped := map[string]vulnRecord{}
		for _, id := range ids {
			full := records[id]
			if full.Withdrawn != "" {
				continue
			}
			key := canonicalVuln(full)
			if prev, ok := grouped[key]; ok {
				full = mergeVuln(prev, full)
			}
			grouped[key] = full
		}
		for _, k := range sortedKeys(grouped) {
			findings = append(findings, vulnFinding(p, grouped[k]))
		}
	}
	return findings, qerr
}

func qkey(q query) string { return q.Package.Ecosystem + "|" + q.Package.Name + "|" + q.Version }

var reUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (c *Client) cachePath(kind, key string) string {
	if c.CacheDir == "" {
		return ""
	}
	return filepath.Join(c.CacheDir, "osv", kind+"-"+hashName(key)+".json")
}

func (c *Client) queryAll(ctx context.Context, queries []query) (map[string][]vulnRecord, error) {
	results := map[string][]vulnRecord{}
	var firstErr error
	type pending struct {
		key string
		q   query
	}
	var todo []pending
	for _, q := range queries {
		todo = append(todo, pending{qkey(q), q})
	}
	failed := map[string]bool{}
	if c.Offline {
		for _, p := range todo {
			failed[p.key] = true
		}
		todo = nil
	}
	for page := 0; page < maxPages && len(todo) > 0; page++ {
		var next []pending
		for i := 0; i < len(todo); i += batchSize {
			chunk := todo[i:min(i+batchSize, len(todo))]
			req := queryBatchReq{}
			for _, p := range chunk {
				req.Queries = append(req.Queries, p.q)
			}
			parsed, err := c.post(ctx, req)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				for _, p := range todo[i:] {
					failed[p.key] = true
				}
				break
			}
			for qi, res := range parsed.Results {
				if qi >= len(chunk) {
					break
				}
				p := chunk[qi]
				results[p.key] = append(results[p.key], res.Vulns...)
				if res.NextPageToken != "" {
					p.q.PageToken = res.NextPageToken
					next = append(next, p)
				}
			}
		}
		todo = next
	}
	if len(todo) > 0 && firstErr == nil {
		firstErr = fmt.Errorf("osv: results truncated after %d pages", maxPages)
	}
	miss := 0
	for _, q := range queries {
		k := qkey(q)
		if failed[k] {
			var cached []vulnRecord
			if readJSON(c.cachePath("q", k), &cached) {
				results[k] = cached
			} else {
				miss++
				c.CacheMiss = true
			}
			continue
		}
		writeJSON(c.cachePath("q", k), results[k])
	}
	if miss > 0 && firstErr == nil {
		if c.Offline {
			firstErr = fmt.Errorf("osv: offline mode, %d queries missing from cache", miss)
		} else {
			firstErr = fmt.Errorf("osv: %d queries failed with no cache", miss)
		}
	}
	if c.Offline && firstErr == nil {
		firstErr = fmt.Errorf("osv: offline mode, using cached results only")
	}
	return results, firstErr
}

func (c *Client) post(ctx context.Context, body queryBatchReq) (queryBatchResp, error) {
	var parsed queryBatchResp
	payload, err := json.Marshal(body)
	if err != nil {
		return parsed, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return parsed, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return parsed, fmt.Errorf("osv query failed (offline?): %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return parsed, fmt.Errorf("osv status %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&parsed)
	return parsed, err
}

// hydrateAll fetches full advisory records with a bounded worker pool.
func (c *Client) hydrateAll(ctx context.Context, want map[string]vulnRecord) (map[string]vulnRecord, int) {
	out := make(map[string]vulnRecord, len(want))
	var mu sync.Mutex
	var wg sync.WaitGroup
	missing := 0
	sem := make(chan struct{}, hydrateJobs)
	for _, id := range sortedKeys(want) {
		stub := want[id]
		if stub.hasDetail() {
			out[id] = stub
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			full, ok := c.hydrate(ctx, stub)
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				missing++
				full = stub
			}
			out[stub.ID] = full
		}()
	}
	wg.Wait()
	return out, missing
}

func (c *Client) hydrate(ctx context.Context, stub vulnRecord) (vulnRecord, bool) {
	cp := c.cachePath("v", stub.ID)
	var cached vulnRecord
	have := readJSON(cp, &cached)
	if have && (c.Offline || stub.Modified == "" || cached.Modified == stub.Modified) {
		return cached, true
	}
	fail := func() (vulnRecord, bool) { return cached, have }
	if c.Offline || reUnsafe.MatchString(stub.ID) {
		return fail()
	}
	base := strings.TrimSuffix(strings.TrimSuffix(c.Endpoint, "/querybatch"), "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/vulns/"+stub.ID, nil)
	if err != nil {
		return fail()
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fail()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fail()
	}
	var v vulnRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&v); err != nil {
		return fail()
	}
	if v.ID == "" {
		v.ID = stub.ID
	}
	writeJSON(cp, v)
	return v, true
}

func cvesOf(v vulnRecord) []string {
	var out []string
	for _, a := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(a, "CVE-") {
			out = append(out, a)
		}
	}
	sort.Strings(out)
	return uniq(out)
}

func canonicalVuln(v vulnRecord) string {
	if c := cvesOf(v); len(c) > 0 {
		return c[0]
	}
	return v.ID
}

func mergeVuln(a, b vulnRecord) vulnRecord {
	if a.Summary == "" {
		a.Summary = b.Summary
	}
	a.Aliases = append(append(append([]string(nil), a.Aliases...), b.ID), b.Aliases...)
	if len(a.Severity) == 0 {
		a.Severity = b.Severity
	}
	if a.DatabaseSpecific.Severity == "" {
		a.DatabaseSpecific = b.DatabaseSpecific
	}
	a.Affected = append(append([]affected(nil), a.Affected...), b.Affected...)
	return a
}

func samePackage(a affected, p Package) bool {
	eco, _, _ := strings.Cut(a.Package.Ecosystem, ":")
	if a.Package.Name == "" {
		return false
	}
	if eco != p.Ecosystem {
		return false
	}
	if p.Ecosystem == "PyPI" {
		return NormalizePyPI(a.Package.Name) == NormalizePyPI(p.Name)
	}
	return a.Package.Name == p.Name
}

// fixedVersion returns the fix for the queried package and version only.
func fixedVersion(v vulnRecord, p Package) string {
	inRange, above := "", ""
	lower := func(cur, cand string) string {
		if cur == "" || CompareVersions(cand, cur) < 0 {
			return cand
		}
		return cur
	}
	for _, aff := range v.Affected {
		if !samePackage(aff, p) {
			continue
		}
		for _, r := range aff.Ranges {
			if r.Type == "GIT" {
				continue
			}
			introduced := ""
			for _, ev := range r.Events {
				if ev.Introduced != "" {
					introduced = ev.Introduced
				}
				if ev.Fixed == "" || CompareVersions(ev.Fixed, p.Version) <= 0 {
					continue
				}
				above = lower(above, ev.Fixed)
				if introduced == "" || introduced == "0" || CompareVersions(p.Version, introduced) >= 0 {
					inRange = lower(inRange, ev.Fixed)
				}
			}
		}
	}
	if inRange != "" {
		return inRange
	}
	return above
}

func vulnFinding(p Package, v vulnRecord) finding.Finding {
	id := canonicalVuln(v)
	sev := finding.SeverityMedium
	evidence := []string{"osv id " + v.ID}
	scored := false
	cvss := 0.0
	for _, s := range v.Severity {
		if score, ok := BaseScore(s.Score); ok {
			cvss = score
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
	malicious := false
	for _, a := range append([]string{v.ID}, v.Aliases...) {
		malicious = malicious || strings.HasPrefix(a, "MAL-")
	}
	category := finding.CatDependency
	if malicious {
		sev, category = finding.SeverityCritical, finding.CatSupply
		evidence = append(evidence, "malicious package advisory: executes at install or import")
	} else if !scored {
		evidence = append(evidence, "severity unavailable from OSV; defaulted to medium rather than assuming high")
	}
	if p.Unresolved {
		evidence = append(evidence, "unresolved manifest range")
	}
	if p.Lockfile != "" {
		evidence = append(evidence, "resolved from "+p.Lockfile)
	}
	fixed := fixedVersion(v, p)
	rem := "Upgrade " + p.Name + " to a patched version listed in " + id + "."
	if malicious {
		rem = "Remove " + p.Name + " and rotate any credentials reachable from machines that installed it."
	} else if fixed != "" {
		rem = "Upgrade " + p.Name + " to " + fixed + " or later."
		evidence = append(evidence, "fixed in "+fixed)
	}
	reach, scope := finding.ReachPotentially, "production"
	if p.Dev {
		reach, scope = finding.ReachDevOnly, "development"
		evidence = append(evidence, "devDependency")
	}
	var imports []string
	for _, a := range v.Affected {
		if samePackage(a, p) {
			for _, im := range a.EcosystemSpecific.Imports {
				imports = append(imports, im.Path)
			}
		}
	}
	sort.Strings(imports)
	aliases := append([]string{v.ID}, v.Aliases...)
	sort.Strings(aliases)
	// A version guessed from a manifest range is not proof of what gets installed.
	confidence := finding.ConfidenceHigh
	if p.Unresolved {
		confidence = finding.ConfidenceMedium
	}
	return finding.Finding{
		RuleID:       "osv." + id,
		Title:        p.Name + "@" + p.Version + " " + id,
		Description:  v.Summary,
		Severity:     sev,
		Confidence:   confidence,
		Category:     category,
		CWE:          "CWE-1395",
		File:         p.File,
		Line:         1,
		Snippet:      p.Name + " " + p.Version,
		Remediation:  rem,
		Evidence:     append(evidence, "aliases: "+strings.Join(uniq(aliases), ", ")),
		Reachability: reach,
		Dev:          p.Dev,
		FixDiff:      fixed,
		CVSS:         cvss,
		CVEs:         cvesOf(v),
		Direct:       p.Direct,
		Scope:        scope,
		Malicious:    malicious,
		VulnImports:  uniq(imports),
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
