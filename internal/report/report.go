package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aditya-c7/faultline/internal/engine"
)

const Version = "2.0.0"

// Write renders findings in the requested format.
func Write(w io.Writer, format string, res engine.ScanResult, color bool) error {
	switch strings.ToLower(format) {
	case "json":
		return writeJSON(w, res)
	case "sarif":
		return writeSARIF(w, res)
	case "md", "markdown":
		return writeMD(w, res)
	case "html":
		return writeHTML(w, res)
	default:
		return writeText(w, res, color)
	}
}

func writeJSON(w io.Writer, res engine.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(map[string]any{
		"tool":     "faultline",
		"version":  Version,
		"root":     res.Root,
		"files":    res.Files,
		"duration": res.Duration.String(),
		"risk":     engine.RiskScore(res.Findings),
		"counts":   engine.Counts(res.Findings),
		"warnings": res.Warnings,
		"findings": res.Findings,
	})
}

func writeText(w io.Writer, res engine.ScanResult, color bool) error {
	graded := engine.GradeFindings(res.Findings)
	c := engine.Counts(graded)
	risk := engine.RiskScore(graded)
	audit := BuildAudit(res)
	review, suppressed := 0, 0
	for _, f := range res.Findings {
		switch f.Tier {
		case "review":
			review++
		case "suppressed":
			suppressed++
		}
	}
	header := fmt.Sprintf("faultline  %s  grade=%s  files=%d  findings=%d  risk=%d/100  %s",
		res.Root, audit.Grade, res.Files, len(res.Findings), risk, res.Duration.Round(time.Millisecond))
	fmt.Fprintln(w, paint(color, "1;36", header))
	fmt.Fprintf(w, "  tiers  confirmed+likely grade inputs=%d  review=%d  suppressed=%d\n", len(graded), review, suppressed)
	fmt.Fprintf(w, "  %s  %s  %s  %s\n\n",
		paint(color, "1;35", fmt.Sprintf("CRIT %d", c[engine.SeverityCritical])),
		paint(color, "1;31", fmt.Sprintf("HIGH %d", c[engine.SeverityHigh])),
		paint(color, "1;33", fmt.Sprintf("MED  %d", c[engine.SeverityMedium])),
		paint(color, "1;34", fmt.Sprintf("LOW  %d", c[engine.SeverityLow])),
	)
	for _, warn := range res.Warnings {
		fmt.Fprintln(w, paint(color, "33", "warning: "+warn))
	}
	if len(res.Findings) == 0 {
		fmt.Fprintln(w, paint(color, "32", "no findings"))
		return nil
	}
	for _, f := range res.Findings {
		sev := strings.ToUpper(string(f.Severity))
		fmt.Fprintf(w, "%s  %s  %s:%d  %s/%s  p%d\n", paintSev(color, f.Severity, fmt.Sprintf("%-8s", sev)), f.RuleID, f.File, f.Line, f.Tier, f.Confidence, f.Priority)
		fmt.Fprintf(w, "         %s\n", f.Title)
		for _, ev := range f.Evidence {
			fmt.Fprintf(w, "         - %s\n", ev)
		}
		if f.Snippet != "" {
			fmt.Fprintf(w, "         %s\n", paint(color, "2", f.Snippet))
		}
		if len(f.Trace) > 0 {
			fmt.Fprintf(w, "         trace:")
			parts := make([]string, 0, len(f.Trace))
			for _, st := range f.Trace {
				parts = append(parts, fmt.Sprintf("%s@%d", st.Kind, st.Line))
			}
			fmt.Fprintf(w, " %s\n", strings.Join(parts, " → "))
		}
		if f.CWE != "" {
			fmt.Fprintf(w, "         %s", f.CWE)
			if f.OWASP != "" {
				fmt.Fprintf(w, "  %s", f.OWASP)
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w)
	}
	return nil
}

func paint(color bool, code, s string) string {
	if !color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func paintSev(color bool, sev engine.Severity, s string) string {
	switch sev {
	case engine.SeverityCritical:
		return paint(color, "1;35", s)
	case engine.SeverityHigh:
		return paint(color, "1;31", s)
	case engine.SeverityMedium:
		return paint(color, "1;33", s)
	default:
		return paint(color, "1;34", s)
	}
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifMessage      `json:"shortDescription"`
	HelpURI          string            `json:"helpUri,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID       string            `json:"ruleId"`
	Level        string            `json:"level"`
	Message      sarifMessage      `json:"message"`
	Locations    []sarifLocation   `json:"locations"`
	CodeFlows    []sarifCodeFlow   `json:"codeFlows,omitempty"`
	Fingerprints map[string]string `json:"fingerprints,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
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

func writeSARIF(w io.Writer, res engine.ScanResult) error {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range res.Findings {
		if _, ok := rules[f.RuleID]; !ok {
			rules[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				Name:             f.RuleID,
				ShortDescription: sarifMessage{Text: f.Title},
				Properties:       map[string]string{"cwe": f.CWE, "owasp": f.OWASP},
			}
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		r := sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: f.Title + ": " + f.Description},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: f.File},
					Region:           sarifRegion{StartLine: line, StartColumn: f.Column},
				},
			}},
			Fingerprints: map[string]string{"faultline/v1": f.Fingerprint},
		}
		if len(f.Trace) > 0 {
			var locs []sarifThreadLoc
			for _, st := range f.Trace {
				sl := st.Line
				if sl < 1 {
					sl = 1
				}
				locs = append(locs, sarifThreadLoc{
					Location: sarifLocation{PhysicalLocation: sarifPhysical{
						ArtifactLocation: sarifArtifact{URI: st.File},
						Region:           sarifRegion{StartLine: sl, StartColumn: st.Column},
					}},
					Kinds: []string{string(st.Kind)},
				})
			}
			r.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{{Locations: locs}}}}
		}
		results = append(results, r)
	}
	var ruleList []sarifRule
	for _, r := range rules {
		ruleList = append(ruleList, r)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "faultline",
				Version:        Version,
				InformationURI: "https://github.com/aditya-c7/faultline",
				Rules:          ruleList,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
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

// ValidSARIF checks required SARIF 2.1.0 fields.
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
	if log.Runs[0].Tool.Driver.Name == "" {
		return fmt.Errorf("missing tool name")
	}
	return nil
}
