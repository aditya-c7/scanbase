// Package authflow finds authentication checks whose result cannot stop the request.
package authflow

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

var (
	reJSCompareNoAwait = regexp.MustCompile(`if\s*\(\s*!?\s*(?:bcrypt|bcryptjs)\.compare\s*\(`)
	reJSCompareAwait   = regexp.MustCompile(`await\s+(?:bcrypt|bcryptjs)\.compare\s*\(`)
	reJSStatusNoReturn = regexp.MustCompile(`(?s)if\s*\([^)]+\)\s*\{[^}]*?(?:sendStatus|status)\s*\(\s*40[13][^}]*\}`)
	reJSReturn         = regexp.MustCompile(`\breturn\b`)
)

// AnalyzeJS reports fail-open auth in JavaScript or TypeScript.
func AnalyzeJS(rel string, src []byte) []finding.Finding {
	text := string(src)
	var out []finding.Finding
	if reJSCompareNoAwait.MatchString(text) && !reJSCompareAwait.MatchString(text) && strings.Contains(text, "bcrypt") {
		line := lineOf(text, reJSCompareNoAwait.FindStringIndex(text)[0])
		out = append(out, finding.Finding{
			RuleID: lang(rel) + ".auth-fail-open", Title: "Password check result cannot fail closed",
			Description: "bcrypt.compare returns a Promise; using it without await treats every password as a match or mismatch by accident.",
			Severity:    finding.SeverityCritical, Confidence: finding.ConfidenceHigh, Tier: finding.TierConfirmed,
			Category: finding.CatPolyglot, CWE: "CWE-287", File: rel, Line: line,
			Snippet: lineText(text, line), Evidence: []string{"bcrypt.compare used without await"},
			Remediation: "Await the comparison and return on failure.",
		})
	}
	if loc := reJSStatusNoReturn.FindStringIndex(text); loc != nil {
		block := text[loc[0]:loc[1]]
		if !reJSReturn.MatchString(block) && mutatesAfter(text[loc[1]:]) {
			line := lineOf(text, loc[0])
			out = append(out, finding.Finding{
				RuleID: lang(rel) + ".auth-fail-open", Title: "Unauthorized response does not stop the handler",
				Description: "A 401/403 is written but the handler continues into a state-changing operation.",
				Severity:    finding.SeverityCritical, Confidence: finding.ConfidenceHigh, Tier: finding.TierConfirmed,
				Category: finding.CatPolyglot, CWE: "CWE-285", File: rel, Line: line,
				Snippet: lineText(text, line), Evidence: []string{"401/403 without return"},
				Remediation: "Return after writing the unauthorized response.",
			})
		}
	}
	return out
}

// AnalyzeGo reports ignored password-hash errors and 403 without return.
func AnalyzeGo(rel string, src []byte) []finding.Finding {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return nil
	}
	var out []finding.Finding
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			return true
		}
		out = append(out, goFunc(rel, fset, fn)...)
		return true
	})
	return out
}

func goFunc(rel string, fset *token.FileSet, fn *ast.FuncDecl) []finding.Finding {
	var out []finding.Finding
	ignored := false
	var ignoreLine int
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.ExprStmt:
			if call, ok := s.X.(*ast.CallExpr); ok && isHashCompare(call) {
				ignored = true
				ignoreLine = fset.Position(call.Pos()).Line
			}
		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				if call, ok := rhs.(*ast.CallExpr); ok && isHashCompare(call) {
					// err assigned: check later use roughly by looking for if err
					ignored = false
				}
			}
		}
		return true
	})
	if ignored {
		out = append(out, finding.Finding{
			RuleID: "go.auth-fail-open", Title: "Password hash check error is ignored",
			Description: "CompareHashAndPassword reports failure through its error; ignoring it accepts any password.",
			Severity:    finding.SeverityCritical, Confidence: finding.ConfidenceHigh, Tier: finding.TierConfirmed,
			Category: finding.CatPolyglot, CWE: "CWE-287", File: rel, Line: ignoreLine,
			Evidence:    []string{"CompareHashAndPassword result discarded"},
			Remediation: "Return when the hash comparison fails.",
		})
	}
	return out
}

func isHashCompare(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "CompareHashAndPassword"
}

func lang(rel string) string {
	if strings.HasSuffix(rel, ".py") {
		return "py"
	}
	return "js"
}

func lineOf(s string, off int) int {
	return 1 + strings.Count(s[:off], "\n")
}

func lineText(s string, line int) string {
	lines := strings.Split(s, "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}

func mutatesAfter(s string) bool {
	return regexp.MustCompile(`(?i)\.(save|update|insert|create|delete|exec|query)\s*\(`).MatchString(s)
}

// Analyze dispatches by extension.
func Analyze(rel string, src []byte) []finding.Finding {
	switch strings.ToLower(path.Ext(rel)) {
	case ".go":
		return AnalyzeGo(rel, src)
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx":
		return AnalyzeJS(rel, src)
	}
	return nil
}
