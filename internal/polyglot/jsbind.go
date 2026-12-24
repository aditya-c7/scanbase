package polyglot

import (
	"regexp"
	"strings"

	"github.com/aditya-c7/faultline/internal/lex"
)

// JSBindings maps local identifiers to child_process exports.
type JSBindings struct {
	Namespace map[string]bool   // cp, child_process
	Funcs     map[string]string // local name -> exec/execSync/spawn/fork
}

var (
	reRequireNS    = regexp.MustCompile(`(?m)(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)`)
	reRequireDestr = regexp.MustCompile(`(?m)(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)`)
	reImportNS     = regexp.MustCompile(`(?m)import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"]`)
	reImportDef    = regexp.MustCompile(`(?m)import\s+([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"]`)
	reImportNamed  = regexp.MustCompile(`(?m)import\s*\{([^}]+)\}\s*from\s*['"](?:node:)?child_process['"]`)
	reDynImport    = regexp.MustCompile(`(?m)(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:await\s+)?import\(\s*['"](?:node:)?child_process['"]\s*\)`)
)

var cpFuncs = map[string]bool{"exec": true, "execSync": true, "spawn": true, "spawnSync": true, "fork": true, "execFile": true, "execFileSync": true}

// ParseJSBindings builds the child_process binding table from original source.
// Matches whose directive is not executable code (comments/strings) are ignored.
// String contents must be read from the original source: the code mask blanks literals.
func ParseJSBindings(code string) JSBindings {
	b := JSBindings{Namespace: map[string]bool{}, Funcs: map[string]string{}}
	toks := lex.Lex(lex.LangJS, []byte(code))
	inCode := func(re *regexp.Regexp) [][]string {
		var out [][]string
		for _, loc := range re.FindAllStringSubmatchIndex(code, -1) {
			if lex.KindAt(toks, loc[0]) != lex.Code {
				continue
			}
			groups := make([]string, len(loc)/2)
			for i := 0; i < len(loc); i += 2 {
				if loc[i] >= 0 {
					groups[i/2] = code[loc[i]:loc[i+1]]
				}
			}
			out = append(out, groups)
		}
		return out
	}
	for _, m := range inCode(reRequireNS) {
		b.Namespace[m[1]] = true
	}
	for _, m := range inCode(reImportNS) {
		b.Namespace[m[1]] = true
	}
	for _, m := range inCode(reImportDef) {
		b.Namespace[m[1]] = true
	}
	addNamed := func(list string) {
		for _, part := range strings.Split(list, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			local, exported := part, part
			if i := strings.Index(part, ":"); i >= 0 { // destructure exec: run
				exported = strings.TrimSpace(part[:i])
				local = strings.TrimSpace(part[i+1:])
			} else if i := strings.Index(part, " as "); i >= 0 {
				exported = strings.TrimSpace(part[:i])
				local = strings.TrimSpace(part[i+4:])
			}
			if cpFuncs[exported] {
				b.Funcs[local] = exported
			}
		}
	}
	for _, m := range inCode(reRequireDestr) {
		addNamed(m[1])
	}
	for _, m := range inCode(reImportNamed) {
		addNamed(m[1])
	}
	for _, m := range inCode(reDynImport) {
		addNamed(m[1])
	}
	return b
}

// ResolvesChildProcess reports whether a call name refers to child_process.
func (b JSBindings) ResolvesChildProcess(recv, name string) bool {
	if recv == "" {
		_, ok := b.Funcs[name]
		return ok
	}
	if b.Namespace[recv] && cpFuncs[name] {
		return true
	}
	return false
}
