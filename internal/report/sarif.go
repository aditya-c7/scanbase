package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/finding"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool         `json:"tool"`
	AutomationDetails map[string]string `json:"automationDetails,omitempty"`
	Invocations       []sarifInvocation `json:"invocations,omitempty"`
	ColumnKind        string            `json:"columnKind,omitempty"`
	Results           []sarifResult     `json:"results"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     sarifMessage      `json:"shortDescription"`
	FullDescription      sarifMessage      `json:"fullDescription"`
	Help                 sarifMessage      `json:"help"`
	HelpURI              string            `json:"helpUri,omitempty"`
	DefaultConfiguration map[string]string `json:"defaultConfiguration"`
	Properties           map[string]any    `json:"properties"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifMessage       `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	CodeFlows           []sarifCodeFlow    `json:"codeFlows,omitempty"`
	Fingerprints        map[string]string  `json:"fingerprints,omitempty"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	BaselineState       string             `json:"baselineState,omitempty"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
	Message          *sarifMessage `json:"message,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifThreadLoc `json:"locations"`
}

type sarifThreadLoc struct {
	Location sarifLocation `json:"location"`
	Kinds    []string      `json:"kinds,omitempty"`
}

// repoPath makes a finding path relative to the repository root.
func repoPath(res engine.ScanResult, file string) string {
	p := filepath.ToSlash(file)
	if filepath.IsAbs(file) || res.RepoPrefix == "" {
		return p
	}
	return path.Join(res.RepoPrefix, p)
}

func artifact(res engine.ScanResult, file string) sarifArtifact {
	a := sarifArtifact{URI: (&url.URL{Path: repoPath(res, file)}).EscapedPath()}
	if !filepath.IsAbs(file) {
		a.URIBaseID = "%SRCROOT%"
	}
	return a
}

func region(src codeframe.Source, file string, line, col int, code string) sarifRegion {
	r := sarifRegion{StartLine: max(1, line)}
	lines := src.Lines(file)
	if line < 1 || line > len(lines) {
		r.StartColumn = max(0, col)
		return r
	}
	text := lines[line-1]
	s, e := codeframe.Span(text, col, code)
	s = min(s, len(text))
	e = min(max(e, s), len(text))
	r.StartColumn = utf8.RuneCountInString(text[:s]) + 1
	r.EndLine = line
	r.EndColumn = r.StartColumn + max(1, utf8.RuneCountInString(text[s:e]))
	return r
}

var cvssRe = regexp.MustCompile(`(?i)cvss[^0-9\n]{0,12}?(10(?:\.0)?|[0-9]\.[0-9])`)

func securitySeverity(f engine.Finding) float64 {
	if f.CVSS > 0 {
		return min(f.CVSS, 10)
	}
	if f.Category == finding.CatDependency {
		if m := cvssRe.FindStringSubmatch(strings.Join(f.Evidence, " ") + " " + f.Description); m != nil {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil && v > 0 {
				return v
			}
		}
	}
	switch f.Severity {
	case engine.SeverityCritical:
		return 9.5
	case engine.SeverityHigh:
		return 8.0
	case engine.SeverityMedium:
		return 5.5
	}
	return 2.0
}

var cweNum = regexp.MustCompile(`(?i)CWE-(\d+)`)

func ruleName(id string) string {
	var b strings.Builder
	for _, part := range strings.FieldsFunc(id, func(r rune) bool { return r == '.' || r == '-' || r == '_' }) {
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

func buildRules(fs []engine.Finding) ([]sarifRule, map[string]int) {
	groups := map[string][]engine.Finding{}
	for _, f := range fs {
		groups[f.RuleID] = append(groups[f.RuleID], f)
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]sarifRule, 0, len(ids))
	index := map[string]int{}
	for i, id := range ids {
		index[id] = i
		first := groups[id][0]
		worst, score, precision := first.Severity, 0.0, "low"
		tags := map[string]bool{}
		for _, f := range groups[id] {
			if f.Severity.Rank() > worst.Rank() {
				worst = f.Severity
			}
			score = max(score, securitySeverity(f))
			if f.Confidence == finding.ConfidenceHigh || (f.Confidence == finding.ConfidenceMedium && precision == "low") {
				precision = string(f.Confidence)
			}
			if m := cweNum.FindStringSubmatch(f.CWE); m != nil {
				n, _ := strconv.Atoi(m[1])
				tags[fmt.Sprintf("external/cwe/cwe-%03d", n)] = true
			}
			if o := strings.Fields(f.OWASP + " " + f.Standards.OWASP2025); len(o) > 0 {
				tags["owasp/"+o[0]] = true
			}
		}
		list := make([]string, 0, len(tags))
		for t := range tags {
			list = append(list, t)
		}
		sort.Strings(list)
		list = append([]string{"security"}, list[:min(len(list), 19)]...)
		g := codeframe.Lookup(id, first.Category)
		title := noDash.Replace(codeframe.Redact(first.Title))
		help := "Why it matters: " + g.Why + "\n\nHow to fix: " + noDash.Replace(codeframe.HowToFix(first))
		md := "**Why it matters:** " + g.Why + "\n\n**How to fix:** " + noDash.Replace(codeframe.HowToFix(first))
		if g.Example != "" {
			md += "\n\n```\n" + g.Example + "\n```"
		}
		rules = append(rules, sarifRule{
			ID: id, Name: ruleName(id),
			ShortDescription:     sarifMessage{Text: title},
			FullDescription:      sarifMessage{Text: g.Why},
			Help:                 sarifMessage{Text: help, Markdown: md},
			HelpURI:              "https://github.com/aditya-c7/scanbase#readme",
			DefaultConfiguration: map[string]string{"level": sarifLevel(worst)},
			Properties:           map[string]any{"tags": list, "precision": precision, "security-severity": strconv.FormatFloat(score, 'f', 1, 64)},
		})
	}
	return rules, index
}

// occurrences numbers findings that share a fingerprint, in line order.
func occurrences(fs []engine.Finding) []string {
	order := make([]int, len(fs))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := fs[order[a]], fs[order[b]]
		if x.File != y.File {
			return x.File < y.File
		}
		if x.Line != y.Line {
			return x.Line < y.Line
		}
		return x.Column < y.Column
	})
	seen := map[string]int{}
	out := make([]string, len(fs))
	for _, i := range order {
		// GitHub expects the content hash plus an occurrence number, so hash the
		// content here rather than reusing the already de-duplicated fingerprint.
		fp := finding.StableFingerprint(fs[i])
		k := fs[i].RuleID + "|" + fs[i].File + "|" + fp
		seen[k]++
		out[i] = fp + ":" + strconv.Itoa(seen[k])
	}
	return out
}

func writeSARIF(w io.Writer, res engine.ScanResult) error {
	src := sources(res)
	fs := clean(res.Findings)
	rules, index := buildRules(fs)
	hashes := occurrences(res.Findings)
	results := []sarifResult{}
	for i, f := range fs {
		raw := res.Findings[i]
		msg := codeframe.Redact(f.Title)
		if f.Description != "" && f.Description != f.Title {
			msg += ": " + codeframe.Redact(f.Description)
		}
		if meta := metaLine(f); meta != "" {
			msg += " [" + codeframe.Redact(meta) + "]"
		}
		r := sarifResult{
			Properties: metaProperties(f),
			RuleID:     f.RuleID, RuleIndex: index[f.RuleID], Level: sarifLevel(f.Severity),
			Message: sarifMessage{Text: noDash.Replace(msg)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: artifact(res, f.File), Region: region(src, f.File, f.Line, f.Column, raw.Snippet),
			}}},
			PartialFingerprints: map[string]string{"primaryLocationLineHash": hashes[i]},
			Fingerprints:        map[string]string{"scanbase/v1": strings.SplitN(hashes[i], ":", 2)[0]},
		}
		if len(f.Trace) > 0 {
			var locs []sarifThreadLoc
			for j, st := range f.Trace {
				text := string(st.Kind)
				if st.Message != "" {
					text += ": " + codeframe.Redact(st.Message)
				}
				locs = append(locs, sarifThreadLoc{
					Location: sarifLocation{
						PhysicalLocation: sarifPhysical{ArtifactLocation: artifact(res, st.File), Region: region(src, st.File, st.Line, st.Column, raw.Trace[j].Code)},
						Message:          &sarifMessage{Text: noDash.Replace(text)},
					},
					Kinds: []string{string(st.Kind)},
				})
			}
			r.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{{Locations: locs}}}}
		}
		if f.Tier == finding.TierSuppressed {
			r.Suppressions = []sarifSuppression{{Kind: "inSource", Justification: f.SuppressedReason}}
		}
		if res.Diff != nil {
			r.BaselineState = "new"
		}
		results = append(results, r)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{Name: "scanbase", Version: Version, SemanticVersion: Version,
				InformationURI: "https://github.com/aditya-c7/scanbase", Rules: rules}},
			AutomationDetails: map[string]string{"id": "scanbase/"},
			Invocations:       []sarifInvocation{{ExecutionSuccessful: !res.IsIncomplete()}},
			ColumnKind:        "unicodeCodePoints",
			Results:           results,
		}},
	})
}

func sarifLevel(s engine.Severity) string {
	switch s {
	case engine.SeverityCritical, engine.SeverityHigh:
		return "error"
	case engine.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// ValidSARIF checks the SARIF 2.1.0 fields GitHub code scanning relies on.
func ValidSARIF(data []byte) error {
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return err
	}
	if log.Version != "2.1.0" {
		return fmt.Errorf("version %q", log.Version)
	}
	if len(log.Runs) == 0 {
		return fmt.Errorf("no runs")
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name == "" {
		return fmt.Errorf("missing tool name")
	}
	if run.Results == nil {
		return fmt.Errorf("results must be an array")
	}
	for _, rule := range run.Tool.Driver.Rules {
		s, _ := rule.Properties["security-severity"].(string)
		v, err := strconv.ParseFloat(s, 64)
		if err != nil || v <= 0 || v > 10 {
			return fmt.Errorf("rule %s: security-severity %q", rule.ID, s)
		}
		tags, _ := rule.Properties["tags"].([]any)
		if len(tags) == 0 || tags[0] != "security" || len(tags) > 20 {
			return fmt.Errorf("rule %s: tags %v", rule.ID, tags)
		}
	}
	for i, r := range run.Results {
		rules := run.Tool.Driver.Rules
		if r.RuleIndex < 0 || r.RuleIndex >= len(rules) || rules[r.RuleIndex].ID != r.RuleID {
			return fmt.Errorf("result %d: ruleIndex does not match %s", i, r.RuleID)
		}
		if r.Message.Text == "" || len(r.Locations) == 0 {
			return fmt.Errorf("result %d: missing message or location", i)
		}
		reg := r.Locations[0].PhysicalLocation.Region
		if reg.StartLine < 1 || (reg.EndColumn != 0 && reg.EndColumn <= reg.StartColumn) {
			return fmt.Errorf("result %d: bad region %+v", i, reg)
		}
		if r.PartialFingerprints["primaryLocationLineHash"] == "" {
			return fmt.Errorf("result %d: missing primaryLocationLineHash", i)
		}
	}
	return nil
}
