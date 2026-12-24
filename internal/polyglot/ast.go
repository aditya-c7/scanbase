package polyglot

import (
	"github.com/aditya-c7/scanbase/internal/finding"
	ir "github.com/aditya-c7/scanbase/internal/taintir"
)

// configRules are lexer rules that prove a bad setting on their own.
var configRules = map[string]bool{"js.tls-reject": true, "js.cors-credentials": true, "py.tls-verify": true}

func analyzeJS(path, ext string, src []byte, lines []string) []finding.Finding {
	lexical := scanJS(path, src, lines)
	fs, ok := runAST(path, lines, func() (*ir.Node, bool, bool) { return parseJS(ext, src) }, jsModel{})
	return combine(fs, lexical, ok)
}

func analyzePython(path string, src []byte, lines []string) []finding.Finding {
	lexical := scanPython(path, src, lines)
	fs, ok := runAST(path, lines, func() (*ir.Node, bool, bool) {
		root, ok := parsePython(src)
		return root, ok, ok
	}, pyModel{})
	return combine(fs, lexical, ok)
}

func runAST(path string, lines []string, parse func() (*ir.Node, bool, bool), m ir.Model) (out []finding.Finding, ok bool) {
	defer func() {
		if recover() != nil {
			out, ok = nil, false
		}
	}()
	root, clean, parsed := parse()
	if !parsed || root == nil {
		return nil, false
	}
	return ir.Run(path, lines, root, m, clean), true
}

// combine keeps lexer config rules next to AST results. When parsing failed the
// lexer results are all that exist and are only worth a review.
func combine(ast, lexical []finding.Finding, parsed bool) []finding.Finding {
	have := map[string]bool{}
	for _, f := range ast {
		have[f.RuleID] = true
	}
	for _, f := range lexical {
		switch {
		case configRules[f.RuleID]:
			if parsed && have[f.RuleID] {
				continue
			}
			f.Flow = &finding.FlowEvidence{Analysis: "config", SourceTrust: "constant", ParseOK: parsed}
			ast = append(ast, f)
		case !parsed:
			f.Tier = finding.TierReview
			f.Evidence = append(f.Evidence, "file could not be parsed, lexical match only")
			ast = append(ast, f)
		}
	}
	return ast
}
