// Package unicodeguard finds hidden Unicode that can smuggle commands or
// reverse displayed text.
package unicodeguard

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Analyze scans one text file for tag characters, bidi overrides, and long
// zero-width or variation-selector runs.
func Analyze(rel string, src []byte) []finding.Finding {
	if len(src) == 0 || finding.IsBinary(src) {
		return nil
	}
	var out []finding.Finding
	line, col := 1, 1
	zw, vs := 0, 0
	var tagRun []rune
	flushTags := func(atLine int) {
		if len(tagRun) == 0 {
			return
		}
		ascii := decodeTags(tagRun)
		out = append(out, finding.Finding{
			RuleID: "agent.hidden-unicode", Title: "Hidden Unicode tag characters",
			Description: "Unicode tags can hide instructions that reviewers and diffs do not show.",
			Severity:    finding.SeverityCritical, Confidence: finding.ConfidenceHigh, Tier: finding.TierConfirmed,
			Category: finding.CatCICD, CWE: "CWE-506", File: rel, Line: atLine,
			Snippet: ascii, Evidence: []string{"decoded tags: " + ascii},
			Remediation: "Remove the invisible tag characters.",
		})
		tagRun = tagRun[:0]
	}
	for i := 0; i < len(src); {
		r, w := utf8.DecodeRune(src[i:])
		if r == utf8.RuneError && w == 1 {
			i++
			col++
			continue
		}
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			// Flag emoji: U+1F3F4 ... U+E007F
			if !inFlagEmoji(src, i) {
				tagRun = append(tagRun, r)
			}
			zw, vs = 0, 0
		case r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0100 && r <= 0xE01EF:
			flushTags(line)
			vs++
			zw = 0
			if vs >= 8 {
				out = append(out, hidden(rel, line, "variation selector run", finding.SeverityHigh))
				vs = 0
			}
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
			flushTags(line)
			if r == 0xFEFF && i == 0 {
				break
			}
			if r == 0x200D { // ZWJ emoji sequences are normal
				zw = 0
				break
			}
			zw++
			vs = 0
			if zw >= 8 && agentFile(rel) {
				out = append(out, hidden(rel, line, "zero-width run", finding.SeverityHigh))
				zw = 0
			}
		case r == 0x202D || r == 0x202E:
			flushTags(line)
			out = append(out, hidden(rel, line, fmt.Sprintf("bidi override U+%04X", r), finding.SeverityHigh))
			zw, vs = 0, 0
		default:
			flushTags(line)
			zw, vs = 0, 0
		}
		if r == '\n' {
			line++
			col = 1
		} else {
			col++
		}
		i += w
	}
	flushTags(line)
	return out
}

func hidden(rel string, line int, why string, sev finding.Severity) finding.Finding {
	return finding.Finding{
		RuleID: "agent.hidden-unicode", Title: "Hidden or reordering Unicode",
		Description: "Invisible or bidi characters can hide code or reverse how a line is read.",
		Severity:    sev, Confidence: finding.ConfidenceHigh, Tier: finding.TierConfirmed,
		Category: finding.CatCICD, CWE: "CWE-838", File: rel, Line: line,
		Evidence: []string{why}, Remediation: "Remove the hidden characters.",
	}
}

func decodeTags(rs []rune) string {
	var b strings.Builder
	for _, r := range rs {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteByte(byte(r - 0xE0000))
		}
	}
	return b.String()
}

func inFlagEmoji(src []byte, i int) bool {
	// Look backward for U+1F3F4 within a short window.
	start := i - 16
	if start < 0 {
		start = 0
	}
	return strings.Contains(string(src[start:i]), "\U0001F3F4")
}

func agentFile(rel string) bool {
	p := "/" + strings.ToLower(rel)
	base := path.Base(p)
	return strings.Contains(p, "/.claude/") || strings.Contains(p, "/.cursor/") || strings.Contains(p, "/.vscode/") ||
		strings.Contains(p, "/.gemini/") || base == "claude.md" || base == "agents.md" || strings.HasSuffix(base, ".mdc")
}
