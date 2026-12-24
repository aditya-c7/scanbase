package finding

import "strings"

// FlowEvidence records why a code finding was raised. It drives tiering.
type FlowEvidence struct {
	Analysis      string   `json:"analysis"`               // taint, pattern or config
	SourceKind    string   `json:"source_kind,omitempty"`  // what produced the value
	SourceTrust   string   `json:"source_trust,omitempty"` // remote, unknown, operator, constant
	SinkArgRole   string   `json:"sink_arg_role,omitempty"`
	Sanitizers    []string `json:"sanitizers,omitempty"`
	CrossFunction bool     `json:"cross_function,omitempty"`
	ParseOK       bool     `json:"parse_ok"`
}

// codeRule reports whether a rule inspects source code and therefore needs
// proof before it may be called confirmed.
func codeRule(id string) bool {
	for _, p := range []string{"go.", "js.", "py.", "ts.", "custom."} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// proofTier is the highest tier the evidence of a code finding supports.
func proofTier(f *Finding) Tier {
	e := f.Flow
	switch {
	case e == nil:
		return TierLikely // pattern match only
	case e.Analysis == "config":
		return TierConfirmed
	case e.SourceTrust == "operator" || e.SourceTrust == "constant":
		return TierReview
	case e.Analysis == "taint" && e.SourceTrust == "remote" && e.ParseOK:
		return TierConfirmed
	}
	return TierLikely
}
