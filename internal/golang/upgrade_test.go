package golang

import (
	"testing"

	"github.com/aditya-c7/scanbase/internal/finding"
)

const head = `package p
import (
  "database/sql"
  "encoding/json"
  "net/http"
  "os"
  ox "os/exec"
  "path/filepath"
  "strings"
  "strconv"
  "fmt"
  "crypto/tls"
)
var db *sql.DB
`

func TestUpgradeTiers(t *testing.T) {
	const c, l, r, none = finding.TierConfirmed, finding.TierLikely, finding.TierReview, finding.Tier("")
	cases := []struct {
		name, body, rule string
		tier             finding.Tier
	}{
		{"http client var", `func h(r *http.Request){ client := &http.Client{}; client.Get(r.FormValue("u")) }`, "go.ssrf", c},
		{"http client field", `type s struct{ hc *http.Client }
func (x *s) h(r *http.Request){ u := r.URL.Query().Get("u"); x.hc.Get(u) }`, "go.ssrf", c},
		{"default client", `func h(r *http.Request){ http.DefaultClient.Get(r.FormValue("u")) }`, "go.ssrf", c},
		{"fixed host", `func h(r *http.Request){ http.Get("https://api.example.com/v1/" + r.FormValue("u")) }`, "go.ssrf", none},
		{"decoder", `func h(r *http.Request){ var body struct{ Q string }; json.NewDecoder(r.Body).Decode(&body); db.Query("SELECT * FROM t WHERE q='" + body.Q + "'") }`, "go.sqli", c},
		{"decoder in if", `func h(r *http.Request){ var b struct{ Q string }; if err := json.NewDecoder(r.Body).Decode(&b); err != nil { return }; db.Query("SELECT " + b.Q) }`, "go.sqli", c},
		{"closure source", `func h(r *http.Request){ get := func() string { return r.FormValue("x") }; os.ReadFile(get()) }`, "go.path", c},
		{"closure sink", `func h(){ http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request){ q := "SELECT " + r.FormValue("q"); db.Query(q) }) }`, "go.sqli", c},
		{"import alias", `func h(r *http.Request){ ox.Command("sh", "-c", r.FormValue("c")) }`, "go.cmdi", c},
		{"route param", `func h(r *http.Request){ f := chi.URLParam(r, "f"); os.ReadFile("/srv/" + f) }`, "go.path", c},
		{"getenv is review", `func h(){ db.Query("SELECT * FROM " + os.Getenv("TABLE")) }`, "go.sqli", r},
		{"helper", `func run(q string){ db.Exec("DELETE FROM t WHERE a=" + q) }
func h(r *http.Request){ run(r.FormValue("a")) }`, "go.sqli", c},
		{"same origin redirect", `func h(w http.ResponseWriter, r *http.Request){ http.Redirect(w, r, "/home?next="+r.FormValue("next"), 302) }`, "go.open-redirect", none},
		{"sprintf same origin", `func h(w http.ResponseWriter, r *http.Request){ u := fmt.Sprintf("/u/%s", r.FormValue("n")); http.Redirect(w, r, u, 302) }`, "go.open-redirect", none},
		{"slash only redirect", `func h(w http.ResponseWriter, r *http.Request){ http.Redirect(w, r, "/"+r.FormValue("next"), 302) }`, "go.open-redirect", c},
		{"open redirect", `func h(w http.ResponseWriter, r *http.Request){ http.Redirect(w, r, r.FormValue("next"), 302) }`, "go.open-redirect", c},
		{"is local", `func h(r *http.Request){ f := r.FormValue("f"); if !filepath.IsLocal(f) { return }; os.ReadFile(f) }`, "go.path", none},
		{"atoi", `func h(r *http.Request){ n, _ := strconv.Atoi(r.FormValue("n")); db.Query(fmt.Sprintf("SELECT %d", n)) }`, "go.sqli", none},
		{"allowlisted column", `func h(r *http.Request){ col := "id"; if r.FormValue("s") == "name" { col = "name" }; db.Query("SELECT * FROM t ORDER BY " + col) }`, "go.sqli", none},
		{"tls config", `var _ = &tls.Config{InsecureSkipVerify: true}
var _ = strings.ToUpper`, "go.tls-skip-verify", c},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []finding.Finding
			for _, f := range Analyze("t.go", []byte(head+tc.body)) {
				if f.RuleID == tc.rule {
					finding.AssignTier(&f)
					got = append(got, f)
				}
			}
			if tc.tier == none {
				if len(got) != 0 {
					t.Fatalf("unexpected %#v", got)
				}
				return
			}
			if len(got) == 0 {
				t.Fatalf("missing %s", tc.rule)
			}
			if got[0].Tier != tc.tier {
				t.Fatalf("tier %s want %s", got[0].Tier, tc.tier)
			}
		})
	}
	_ = l
}
