package lex

import (
	"strings"
	"testing"
)

func TestJSCommentsAndStringsAreNotCode(t *testing.T) {
	src := []byte("eval(user);\n// eval(comment)\n/* eval(block) */\nvar s = \"eval(string)\";\n")
	mask := string(CodeMask(LangJS, src))
	if !strings.Contains(mask, "eval(user)") {
		t.Fatal(mask)
	}
	if strings.Contains(mask, "eval(comment)") || strings.Contains(mask, "eval(block)") || strings.Contains(mask, "eval(string)") {
		t.Fatalf("non-code leaked: %q", mask)
	}
}

func TestTemplateExpressionStaysCode(t *testing.T) {
	src := []byte("exec(`ls ${user}`)")
	mask := string(CodeMask(LangJS, src))
	if !strings.Contains(mask, "${user}") && !strings.Contains(mask, "user") {
		t.Fatalf("template expression lost: %q", mask)
	}
}

func TestPythonComment(t *testing.T) {
	src := []byte("eval(x)\n# eval(nope)\n")
	mask := string(CodeMask(LangPython, src))
	if strings.Contains(mask, "eval(nope)") {
		t.Fatal(mask)
	}
	if !strings.Contains(mask, "eval(x)") {
		t.Fatal(mask)
	}
}

func TestOffsetsPreserved(t *testing.T) {
	src := []byte("a\n// hi\nb")
	toks := Lex(LangJS, src)
	if len(toks) == 0 {
		t.Fatal("no tokens")
	}
	found := false
	for _, tok := range toks {
		if tok.Kind == LineComment {
			found = true
			if tok.Line != 2 {
				t.Fatalf("comment line %d", tok.Line)
			}
		}
	}
	if !found {
		t.Fatal("missing comment token")
	}
}
