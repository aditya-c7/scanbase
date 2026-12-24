package taintir

import (
	"sort"
	"strconv"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Sink describes a dangerous argument position.
type Sink struct {
	Class       San
	RuleID      string
	Title       string
	Description string
	Severity    finding.Severity
	Category    finding.Category
	CWE         string
	Remediation string
	Role        string // query-text, shell-string, url, path, html, code, data
}

// Report raises s for value v at node at, applying trust based tiering.
// Remote data is the only input that can produce a confirmed finding.
func (e *Engine) Report(s Sink, v Val, at *Node) {
	// dangerous APIs are worth a review note even without attacker data
	dangerous := s.Class == SanCode || s.Class == SanDeser || s.Class == SanShell
	textSink := s.Class == SanSQL || s.Class == SanShell
	conf := finding.ConfidenceHigh
	sev := s.Severity
	tier := finding.Tier("")
	why := ""
	switch {
	case v.Trust > TrustNone && v.Safe&s.Class != 0:
		return
	case v.Trust == TrustRemote:
		why = "remote input reaches the " + s.Role + " argument with no applicable sanitizer"
	case v.Trust == TrustUnknown && textSink && v.Built:
		conf = finding.ConfidenceMedium
		why = "dynamic " + s.Role + " built from a value of unknown origin"
	case v.Trust == TrustUnknown && (dangerous || s.Role == "html"):
		conf, tier = finding.ConfidenceLow, finding.TierReview
		why = "value of unknown origin, no remote path proven"
	case v.Trust == TrustOperator:
		conf, tier = finding.ConfidenceLow, finding.TierReview
		why = "operator controlled input (environment, arguments or local file)"
	case v.Trust == TrustNone && dangerous && !v.Const:
		conf, tier = finding.ConfidenceLow, finding.TierReview
		why = "non-literal argument, no untrusted source found"
	case v.Trust == TrustNone && dangerous:
		conf, tier = finding.ConfidenceLow, finding.TierReview
		sev = finding.SeverityLow
		why = "constant string literal argument"
	default:
		return
	}
	rule, title, desc := s.RuleID, s.Title, s.Description
	if s.Class == SanPath {
		if name := pathValueName(v); (name != "" && e.Marked("weak-path:"+name)) || v.WeakPath {
			rule = langPrefix(e.Path) + ".path-prefix-bypass"
			title = "Path prefix check without a trailing separator"
			desc = "startsWith/HasPrefix without a path separator lets a sibling directory with a longer name escape the base."
		}
	}
	f := finding.Finding{
		RuleID: rule, Title: title, Description: desc,
		Severity: sev, Confidence: conf, Tier: tier, Category: s.Category, CWE: s.CWE,
		Remediation: s.Remediation, File: e.Path, Line: at.Line, Column: at.Col,
		Snippet: e.snippet(at.Line), Evidence: []string{why},
		Flow: &finding.FlowEvidence{Analysis: "pattern", SourceTrust: v.Trust.String(), SinkArgRole: s.Role, ParseOK: e.ParseOK},
	}
	if v.Trust > TrustNone && len(v.Trace) > 0 {
		f.Flow.Analysis = "taint"
		f.Flow.SourceKind = v.Trace[0].Message
		f.Flow.CrossFunction = e.depth > 0
		f.Trace = append(append([]finding.TraceStep{}, v.Trace...), e.step(at, finding.TraceSink, s.Title))
	}
	e.emit(f, v.Trust)
}

func pathValueName(v Val) string {
	if v.Type != "" && !strings.Contains(v.Type, ".") {
		return v.Type
	}
	return ""
}

func langPrefix(p string) string {
	switch {
	case strings.HasSuffix(p, ".py"):
		return "py"
	default:
		return "js"
	}
}

// Config raises a provably bad literal configuration.
func (e *Engine) Config(s Sink, at *Node, why string) {
	e.emit(finding.Finding{
		RuleID: s.RuleID, Title: s.Title, Description: s.Description, Severity: s.Severity,
		Confidence: finding.ConfidenceHigh, Category: s.Category, CWE: s.CWE, Remediation: s.Remediation,
		File: e.Path, Line: at.Line, Column: at.Col, Snippet: e.snippet(at.Line), Evidence: []string{why},
		Flow: &finding.FlowEvidence{Analysis: "config", SourceTrust: "constant", ParseOK: e.ParseOK},
	}, TrustRemote)
}

// emit keeps one finding per rule and location, preferring the most trusted evidence.
func (e *Engine) emit(f finding.Finding, t Trust) {
	key := f.RuleID + ":" + strconv.Itoa(f.Line) + ":" + strconv.Itoa(f.Column)
	if old, ok := e.found[key]; ok && old.trust >= t {
		return
	}
	e.found[key] = hit{f, t}
}

func (e *Engine) results() []finding.Finding {
	out := make([]finding.Finding, 0, len(e.found))
	for _, h := range e.found {
		out = append(out, h.f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Column != out[j].Column {
			return out[i].Column < out[j].Column
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}
