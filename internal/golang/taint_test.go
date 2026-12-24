package golang

import (
	"strings"
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

func findingsFor(t *testing.T, src string) []finding.Finding {
	t.Helper()
	return Analyze("t.go", []byte(src))
}

func hasRule(fs []finding.Finding, rule string) bool {
	for _, f := range fs {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestSQLInjectionTruePositive(t *testing.T) {
	src := `package p
import (
  "database/sql"
  "net/http"
)
func h(db *sql.DB, r *http.Request) {
  id := r.URL.Query().Get("id")
  q := "SELECT * FROM users WHERE id = " + id
  db.Query(q)
}`
	fs := findingsFor(t, src)
	if !hasRule(fs, "go.sqli") {
		t.Fatalf("expected sqli, got %#v", fs)
	}
	var trace int
	for _, f := range fs {
		if f.RuleID == "go.sqli" {
			trace = len(f.Trace)
		}
	}
	if trace < 2 {
		t.Fatalf("expected source→sink trace, got %d", trace)
	}
}

func TestSQLParameterizedTrueNegative(t *testing.T) {
	src := `package p
import (
  "database/sql"
  "net/http"
)
func h(db *sql.DB, r *http.Request) {
  id := r.URL.Query().Get("id")
  db.Query("SELECT * FROM users WHERE id = $1", id)
}`
	fs := findingsFor(t, src)
	if hasRule(fs, "go.sqli") {
		t.Fatalf("parameterized query should be safe: %#v", fs)
	}
}

func TestSQLAtoiSanitized(t *testing.T) {
	src := `package p
import (
  "database/sql"
  "net/http"
  "strconv"
)
func h(db *sql.DB, r *http.Request) {
  n, _ := strconv.Atoi(r.FormValue("id"))
  q := "SELECT * FROM users WHERE id = " + strconv.Itoa(n)
  db.Query(q)
}`
	// strconv.Itoa of a numeric sanitized value: our analyzer marks Atoi result numeric,
	// but Itoa of numeric may not propagate numeric. The assignment n, _ := Atoi is numeric.
	// Concat of Itoa(n): n is numeric ident? We store numeric on n. eval Ident returns numeric val with tainted false.
	fs := findingsFor(t, src)
	if hasRule(fs, "go.sqli") {
		t.Fatalf("atoi-sanitized id should not be sqli: %#v", fs)
	}
}

func TestCommandInjectionShell(t *testing.T) {
	src := `package p
import (
  "net/http"
  "os/exec"
)
func h(r *http.Request) {
  exec.Command("sh", "-c", r.FormValue("cmd")).Run()
}`
	if !hasRule(findingsFor(t, src), "go.cmdi") {
		t.Fatal("expected cmdi")
	}
}

func TestCommandArgvSafe(t *testing.T) {
	src := `package p
import (
  "net/http"
  "os/exec"
)
func h(r *http.Request) {
  exec.Command("grep", "-F", r.FormValue("pat"), "file").Run()
}`
	if hasRule(findingsFor(t, src), "go.cmdi") {
		t.Fatal("argv grep should not be cmdi")
	}
}

func TestPathTraversalAndSanitized(t *testing.T) {
	bad := `package p
import (
  "net/http"
  "os"
)
func h(r *http.Request) {
  os.ReadFile(r.URL.Query().Get("f"))
}`
	if !hasRule(findingsFor(t, bad), "go.path") {
		t.Fatal("expected path traversal")
	}
	good := `package p
import (
  "net/http"
  "os"
  "path/filepath"
  "strings"
)
func h(r *http.Request) {
  base := "/data"
  p := filepath.Clean(r.URL.Query().Get("f"))
  if !strings.HasPrefix(p, base) {
    return
  }
  os.ReadFile(p)
}`
	if !hasRule(findingsFor(t, good), "go.path-prefix-bypass") && !hasRule(findingsFor(t, good), "go.path") {
		t.Fatalf("prefix without separator must stay flagged: %#v", findingsFor(t, good))
	}
	safe := `package p
import (
  "net/http"
  "os"
  "path/filepath"
  "strings"
)
func h(r *http.Request) {
  base := "/data"
  p := filepath.Clean(filepath.Join(base, r.URL.Query().Get("f")))
  if !strings.HasPrefix(p, base+"/") {
    return
  }
  os.ReadFile(p)
}`
	if hasRule(findingsFor(t, safe), "go.path") || hasRule(findingsFor(t, safe), "go.path-prefix-bypass") {
		t.Fatalf("separator-aware prefix should be safe: %#v", findingsFor(t, safe))
	}
}

func TestSSRFAndXSS(t *testing.T) {
	src := `package p
import (
  "html/template"
  "net/http"
)
func h(w http.ResponseWriter, r *http.Request) {
  http.Get(r.FormValue("u"))
  w.Write([]byte(r.FormValue("x")))
  _ = template.HTML(r.FormValue("y"))
}`
	fs := findingsFor(t, src)
	if !hasRule(fs, "go.ssrf") || !hasRule(fs, "go.xss.writer") || !hasRule(fs, "go.xss.template") {
		t.Fatalf("expected ssrf+xss, got %#v", rules(fs))
	}
}

func TestXSSEscaped(t *testing.T) {
	src := `package p
import (
  "html"
  "net/http"
)
func h(w http.ResponseWriter, r *http.Request) {
  w.Write([]byte(html.EscapeString(r.FormValue("x"))))
}`
	if hasRule(findingsFor(t, src), "go.xss.writer") {
		t.Fatal("escaped write should be safe")
	}
}

func TestInterprocReturnAndSink(t *testing.T) {
	src := `package p
import (
  "database/sql"
  "net/http"
)
func extract(r *http.Request) string { return r.FormValue("q") }
func run(db *sql.DB, q string) { db.Query("SELECT * FROM t WHERE x = '" + q + "'") }
func h(db *sql.DB, r *http.Request) {
  q := extract(r)
  db.Query(q)
  run(db, r.Header.Get("X-Q"))
}`
	fs := AnalyzePackage([]SourceFile{{Path: "t.go", Src: []byte(src)}}, Options{})
	if !hasRule(fs, "go.sqli") {
		t.Fatalf("expected interproc sqli, got %#v", rules(fs))
	}
	foundChain := false
	for _, f := range fs {
		if f.RuleID != "go.sqli" {
			continue
		}
		blob := ""
		for _, st := range f.Trace {
			blob += st.Message + " "
		}
		if strings.Contains(blob, "extract") || strings.Contains(blob, "run") || strings.Contains(blob, "passed") || strings.Contains(blob, "returned") {
			foundChain = true
		}
	}
	if !foundChain {
		t.Fatalf("expected multi-hop trace, findings=%#v", fs)
	}
}

func TestOpenRedirect(t *testing.T) {
	src := `package p
import "net/http"
func h(w http.ResponseWriter, r *http.Request) {
  http.Redirect(w, r, r.URL.Query().Get("next"), 302)
}`
	if !hasRule(findingsFor(t, src), "go.open-redirect") {
		t.Fatal("expected open redirect")
	}
}

func TestGORMRaw(t *testing.T) {
	src := `package p
import (
  "fmt"
  "net/http"
)
type DB struct{}
func (DB) Raw(string) {}
func h(db DB, r *http.Request) {
  db.Raw(fmt.Sprintf("SELECT * FROM t WHERE id = %s", r.FormValue("id")))
}`
	if !hasRule(findingsFor(t, src), "go.sqli") {
		t.Fatal("expected gorm sqli")
	}
}

func rules(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID)
	}
	return out
}
