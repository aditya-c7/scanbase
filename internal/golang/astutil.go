package golang

import (
	"go/ast"
	"go/token"
	"strings"
	"unicode"
)

func exprString(e ast.Expr) string {
	if e == nil {
		return ""
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	case *ast.CallExpr:
		return exprString(x.Fun) + "(...)"
	case *ast.IndexExpr:
		return exprString(x.X) + "[...]"
	case *ast.StarExpr:
		return "*" + exprString(x.X)
	case *ast.ParenExpr:
		return exprString(x.X)
	case *ast.UnaryExpr:
		return x.Op.String() + exprString(x.X)
	case *ast.BasicLit:
		return x.Value
	case *ast.BinaryExpr:
		return exprString(x.X) + " " + x.Op.String() + " " + exprString(x.Y)
	default:
		return ""
	}
}

func identName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.ParenExpr:
		return identName(x.X)
	case *ast.StarExpr:
		return identName(x.X)
	default:
		return ""
	}
}

func selector(e ast.Expr) (recv string, sel string, ok bool) {
	s, ok := e.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	return exprString(s.X), s.Sel.Name, true
}

func callParts(call *ast.CallExpr) (recv, name string) {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return "", f.Name
	case *ast.SelectorExpr:
		return exprString(f.X), f.Sel.Name
	case *ast.ParenExpr:
		return callParts(&ast.CallExpr{Fun: f.X, Args: call.Args})
	default:
		return "", ""
	}
}

func isStringLit(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			return strings.Trim(x.Value, "`'\""), true
		}
	case *ast.ParenExpr:
		return isStringLit(x.X)
	}
	return "", false
}

func looksLikeSQL(s string) bool {
	u := strings.ToUpper(s)
	for _, kw := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "UNION", "WHERE", " FROM ", "INTO "} {
		if strings.Contains(u, kw) {
			return true
		}
	}
	return false
}

func isShell(name string) bool {
	n := strings.ToLower(name)
	n = strings.TrimSuffix(n, ".exe")
	switch n {
	case "sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh", "fish":
		return true
	}
	return false
}

func tokenOrPasswordFunc(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"token", "secret", "password", "passwd", "apikey", "api_key", "nonce", "session", "credential", "privatekey", "otp"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

func isRequestRecv(recv string) bool {
	r := strings.ToLower(recv)
	switch r {
	case "r", "req", "request", "c", "ctx", "context":
		return true
	}
	return strings.HasSuffix(r, ".request") || strings.HasSuffix(r, "req")
}

func exportedOrIdent(name string) bool {
	if name == "" {
		return false
	}
	return unicode.IsLetter(rune(name[0]))
}

func lineOf(fset *token.FileSet, pos token.Pos) int {
	if fset == nil || !pos.IsValid() {
		return 0
	}
	return fset.Position(pos).Line
}

func colOf(fset *token.FileSet, pos token.Pos) int {
	if fset == nil || !pos.IsValid() {
		return 0
	}
	return fset.Position(pos).Column
}
