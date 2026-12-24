package fix

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// candidate is one possible patch found in a file.
type candidate struct {
	rule          string         // rule id used when no finding is required
	match         *regexp.Regexp // finding rule ids this fixer answers
	standalone    bool           // may run without a reported finding
	line, endLine int
	applicability Applicability
	note          string
	edits         []Edit
}

var (
	reTLSRule    = regexp.MustCompile(`^go\.tls-skip-verify$`)
	reCookieRule = regexp.MustCompile(`^(go\.insecure-cookie|web\.cookie-missing-(httponly|secure))$`)
	reSlowRule   = regexp.MustCompile(`^go\.(slowloris|http-no-timeout)$`)
	reUserRule   = regexp.MustCompile(`^docker\.missing-user$`)
	rePermRule   = regexp.MustCompile(`^gha\.permissions-missing$`)
	reBlankRule  = regexp.MustCompile(`^web\.target-blank$`)
)

func candidates(rel string, src []byte) []candidate {
	base := path.Base(rel)
	ext := strings.ToLower(path.Ext(rel))
	switch {
	case ext == ".go":
		return goCandidates(src)
	case (ext == ".yml" || ext == ".yaml") && strings.Contains("/"+rel, "/.github/workflows/"):
		return workflowCandidates(src)
	case base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") || ext == ".dockerfile":
		return dockerCandidates(src)
	case ext == ".html" || ext == ".htm" || ext == ".jsx" || ext == ".tsx" || ext == ".vue" || ext == ".svelte":
		return blankCandidates(src)
	}
	return nil
}

func insert(at int, text string) Edit { return Edit{Start: at, End: at, New: text} }

func importName(f *ast.File, p string) string {
	for _, im := range f.Imports {
		if v, _ := strconv.Unquote(im.Path.Value); v == p {
			if im.Name != nil {
				return im.Name.Name
			}
			return path.Base(p)
		}
	}
	return ""
}

func isType(t ast.Expr, pkg, name string) bool {
	sel, ok := t.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && pkg != "" && id.Name == pkg
}

// addFields inserts keyed fields right after the opening brace.
func addFields(fset *token.FileSet, src []byte, lit *ast.CompositeLit, fields []string) (Edit, bool) {
	for _, e := range lit.Elts {
		if _, ok := e.(*ast.KeyValueExpr); !ok {
			return Edit{}, false
		}
	}
	lb := fset.Position(lit.Lbrace).Offset
	if len(lit.Elts) > 0 && fset.Position(lit.Elts[0].Pos()).Line > fset.Position(lit.Lbrace).Line {
		first := fset.Position(lit.Elts[0].Pos()).Offset
		indent := string(src[bytes.LastIndexByte(src[:first], '\n')+1 : first])
		var b strings.Builder
		for _, f := range fields {
			b.WriteString("\n" + indent + f + ",")
		}
		return insert(lb+1, b.String()), true
	}
	text := strings.Join(fields, ", ")
	if len(lit.Elts) > 0 {
		text += ", "
	}
	return insert(lb+1, text), true
}

func goCandidates(src []byte) []candidate {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, parser.ParseComments)
	if err != nil {
		return nil
	}
	httpName, timeName, tlsName := importName(f, "net/http"), importName(f, "time"), importName(f, "crypto/tls")
	line := func(p token.Pos) int { return fset.Position(p).Line }
	var out []candidate
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		has := map[string]ast.Expr{}
		for _, e := range lit.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				if k, ok := kv.Key.(*ast.Ident); ok {
					has[k.Name] = kv.Value
				}
			}
		}
		switch {
		case isType(lit.Type, tlsName, "Config"):
			if v, ok := has["InsecureSkipVerify"].(*ast.Ident); ok && v.Name == "true" {
				at := fset.Position(v.Pos()).Offset
				out = append(out, candidate{rule: "go.tls-skip-verify", match: reTLSRule, line: line(v.Pos()), endLine: line(v.Pos()), applicability: Safe,
					note:  "certificate verification is restored; servers with self-signed certificates need RootCAs",
					edits: []Edit{{Start: at, End: at + 4, Old: "true", New: "false"}}})
			}
		case isType(lit.Type, httpName, "Cookie"):
			want := []struct{ key, val string }{{"HttpOnly", "true"}, {"Secure", "true"}, {"SameSite", httpName + ".SameSiteLaxMode"}}
			var add []string
			var edits []Edit
			for _, w := range want {
				v, ok := has[w.key]
				if !ok {
					add = append(add, w.key+": "+w.val)
					continue
				}
				if id, ok := v.(*ast.Ident); ok && id.Name == "false" {
					at := fset.Position(id.Pos()).Offset
					edits = append(edits, Edit{Start: at, End: at + 5, Old: "false", New: "true"})
				}
			}
			if len(add) > 0 {
				if e, ok := addFields(fset, src, lit, add); ok {
					edits = append(edits, e)
				}
			}
			if len(edits) > 0 {
				out = append(out, candidate{rule: "go.insecure-cookie", match: reCookieRule, line: line(lit.Pos()), endLine: line(lit.End()), applicability: Safe,
					note: "Secure cookies are not sent over plain HTTP", edits: edits})
			}
		case isType(lit.Type, httpName, "Server") && timeName != "" && timeName != "_":
			if _, ok := has["ReadHeaderTimeout"]; ok {
				return true
			}
			if _, ok := has["ReadTimeout"]; ok {
				return true
			}
			if e, ok := addFields(fset, src, lit, []string{"ReadHeaderTimeout: 5 * " + timeName + ".Second"}); ok {
				out = append(out, candidate{rule: "go.slowloris", match: reSlowRule, line: line(lit.Pos()), endLine: line(lit.End()), applicability: Safe, edits: []Edit{e}})
			}
		}
		return true
	})
	return out
}

var reWrites = regexp.MustCompile(`(?i)GITHUB_TOKEN|github\.token|release|publish|deploy|git push|gh (pr|issue|api)|upload-sarif|pages|packages|stale|labeler`)

func workflowCandidates(src []byte) []candidate {
	var doc yaml.Node
	if yaml.Unmarshal(src, &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	root := doc.Content[0]
	var jobs *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		switch root.Content[i].Value {
		case "permissions":
			return nil
		case "jobs":
			jobs = root.Content[i]
		}
	}
	if jobs == nil || jobs.Column != 1 || root.Style&yaml.FlowStyle != 0 {
		return nil
	}
	off := 0
	for n := 1; n < jobs.Line; n++ {
		i := bytes.IndexByte(src[off:], '\n')
		if i < 0 {
			return nil
		}
		off += i + 1
	}
	c := candidate{rule: "gha.permissions-missing", match: rePermRule, standalone: true, line: jobs.Line, endLine: jobs.Line, applicability: Safe,
		note: "jobs that write with the default token need their own permissions block", edits: []Edit{insert(off, "permissions: read-all\n\n")}}
	if reWrites.Match(src) {
		c.applicability = Unsafe
		c.note = "this workflow looks like it writes with the default token; grant those jobs write access before applying"
	}
	return []candidate{c}
}

var reExpose = regexp.MustCompile(`(?im)^\s*EXPOSE\s+(?:\S+\s+)*?([0-9]{1,3})(?:/\w+)?(?:\s|$)`)

func dockerCandidates(src []byte) []candidate {
	type instr struct {
		word, arg string
		off, line int
	}
	var ins []instr
	off, cont := 0, false
	for n, l := range strings.SplitAfter(string(src), "\n") {
		t := strings.TrimSpace(l)
		if !cont && t != "" && !strings.HasPrefix(t, "#") {
			fields := strings.Fields(t)
			ins = append(ins, instr{strings.ToUpper(fields[0]), strings.Join(fields[1:], " "), off, n + 1})
		}
		if t != "" && !strings.HasPrefix(t, "#") {
			cont = strings.HasSuffix(t, "\\")
		}
		off += len(l)
	}
	from := -1
	for i, in := range ins {
		if in.word == "FROM" {
			from = i
		}
	}
	if from < 0 || cont {
		return nil
	}
	at, atLine, user, base := len(src), 0, "", ins[from].arg
	for _, in := range ins[from+1:] {
		switch in.word {
		case "USER":
			user = in.arg
		case "CMD", "ENTRYPOINT":
			if at == len(src) {
				at, atLine = in.off, in.line
			}
		}
	}
	if user != "" || strings.Contains(base, "nonroot") {
		return nil
	}
	text := "USER 65532:65532\n"
	if at == len(src) {
		atLine = ins[len(ins)-1].line
		if len(src) > 0 && src[len(src)-1] != '\n' {
			text = "\n" + text
		}
	}
	c := candidate{rule: "docker.missing-user", match: reUserRule, line: atLine, endLine: atLine, applicability: Safe,
		note: "files the app writes must be owned by uid 65532", edits: []Edit{insert(at, text)}}
	if m := reExpose.FindSubmatch(src); m != nil {
		if port, _ := strconv.Atoi(string(m[1])); port < 1024 {
			c.applicability, c.note = Unsafe, "a non-root user may not be able to bind port "+string(m[1])
		}
	}
	return []candidate{c}
}

var (
	reTagStart = regexp.MustCompile(`<(a|area|form)[\s/>]`)
	reBlank    = regexp.MustCompile(`(?i)\starget\s*=\s*(?:"_blank"|'_blank'|\{\s*["']_blank["']\s*\})`)
	reRel      = regexp.MustCompile(`(?i)\srel\s*=\s*(?:"([^"]*)"|'([^']*)'|(\{))?`)
)

// tagEnd finds the closing > of a tag, skipping quotes and JSX braces.
func tagEnd(src []byte, i int) int {
	depth, quote := 0, byte(0)
	for ; i < len(src); i++ {
		switch c := src[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '{':
			depth++
		case c == '}':
			depth--
		case c == '>' && depth <= 0:
			return i
		case c == '<' && depth <= 0:
			return -1
		}
	}
	return -1
}

func inComment(src []byte, at int) bool {
	before := src[:at]
	if bytes.LastIndex(before, []byte("<!--")) > bytes.LastIndex(before, []byte("-->")) {
		return true
	}
	if bytes.LastIndex(before, []byte("/*")) > bytes.LastIndex(before, []byte("*/")) {
		return true
	}
	lead := bytes.TrimSpace(before[bytes.LastIndexByte(before, '\n')+1:])
	// Markup inside a string or comment line is left alone.
	return bytes.HasPrefix(lead, []byte("//")) || bytes.HasSuffix(lead, []byte("\"")) || bytes.HasSuffix(lead, []byte("'")) || bytes.HasSuffix(lead, []byte("`"))
}

func blankCandidates(src []byte) []candidate {
	var out []candidate
	for _, m := range reTagStart.FindAllIndex(src, -1) {
		start := m[0]
		end := tagEnd(src, m[1]-1)
		if end < 0 || inComment(src, start) {
			continue
		}
		tag := src[start : end+1]
		blank := reBlank.FindIndex(tag)
		if blank == nil || bytes.Contains(tag, []byte("{...")) {
			continue
		}
		line := bytes.Count(src[:start], []byte("\n")) + 1
		c := candidate{rule: "web.target-blank", match: reBlankRule, standalone: true, line: line, endLine: line + bytes.Count(tag, []byte("\n")), applicability: Safe}
		rel := reRel.FindSubmatchIndex(tag)
		switch {
		case rel == nil:
			c.edits = []Edit{insert(start+blank[1], ` rel="noopener noreferrer"`)}
		case rel[6] >= 0:
			continue // computed rel: leave it to a human
		default:
			g := 2
			if rel[2] < 0 {
				g = 4
			}
			if rel[g] < 0 {
				continue
			}
			val := string(tag[rel[g]:rel[g+1]])
			tokens := map[string]bool{}
			for _, t := range strings.Fields(strings.ToLower(val)) {
				tokens[t] = true
			}
			if tokens["noopener"] || tokens["noreferrer"] {
				continue
			}
			c.edits = []Edit{{Start: start + rel[g], End: start + rel[g+1], Old: val, New: strings.TrimSpace(val + " noopener noreferrer")}}
		}
		out = append(out, c)
	}
	return out
}

// validate rejects patched content that no longer parses.
func validate(rel string, data []byte) error {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".go":
		_, err := parser.ParseFile(token.NewFileSet(), rel, data, parser.ParseComments)
		return err
	case ".yml", ".yaml":
		var v yaml.Node
		return yaml.Unmarshal(data, &v)
	}
	return nil
}
