package golang

import (
	"strings"

	"github.com/aditya-c7/faultline/internal/finding"
)

func filterIgnored(fs []finding.Finding, lines []string) []finding.Finding {
	out := fs[:0]
	for _, f := range fs {
		if ig, ok := finding.IgnoreFor(lines, f.Line, f.RuleID); ok {
			f.Tier = finding.TierSuppressed
			f.SuppressedReason = ig.Reason
			f.Evidence = append(f.Evidence, "suppressed: "+ig.Reason)
		}
		out = append(out, f)
	}
	return out
}

// IsGoFile reports whether path should be parsed as Go.
func IsGoFile(path string) bool {
	return strings.HasSuffix(path, ".go")
}
