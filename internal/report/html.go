package report

import (
	"fmt"
	"html"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/aditya-c7/scanbase/internal/codeframe"
	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/gitdiff"
)

func engineOf(rule string) string {
	e, _, _ := strings.Cut(rule, ".")
	return e
}

func gitInfo(root string) string {
	head, err := gitdiff.Git(root, "rev-parse", "--short", "HEAD")
	if err != nil {
		return ""
	}
	branch, _ := gitdiff.Git(root, "rev-parse", "--abbrev-ref", "HEAD")
	return strings.TrimSpace(branch) + " @ " + strings.TrimSpace(head)
}

func writeHTML(w io.Writer, res engine.ScanResult) error {
	a := BuildAudit(res)
	src := sources(res)
	esc := func(s string) string { return html.EscapeString(codeframe.Redact(s)) }
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	p("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
	p("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">")
	p("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
	p("<title>scanbase pre-audit: grade %s</title>\n<style>%s</style></head><body>\n", esc(a.Grade), htmlCSS)

	p("<header><p class=\"eyebrow\">scanbase %s pre-audit report</p><h1>Security Grade <span class=\"grade g%s\">%s</span></h1>", Version, esc(a.Grade), esc(a.Grade))
	p("<p class=\"muted\">Target <code>%s</code> | %s | %d files | %s", esc(res.Root), time.Now().Format("2006-01-02 15:04 MST"), res.Files, res.Duration.Round(time.Millisecond))
	if g := gitInfo(res.Root); g != "" {
		p(" | %s", esc(g))
	}
	p("</p>")
	if d := DiffLine(res); d != "" {
		p("<p>%s</p>", esc(d))
	}
	p("</header>\n")

	t := tiers(res.Findings)
	p("<section id=\"summary\"><h2>Executive summary</h2><p>%s</p><p class=\"muted\">%s</p><div class=\"pills\">", esc(a.GradeWhy), esc(a.Formula))
	for _, s := range []engine.Severity{engine.SeverityCritical, engine.SeverityHigh, engine.SeverityMedium, engine.SeverityLow} {
		p("<span class=\"pill %s\">%s %d</span>", s, s, a.Counts[s])
	}
	p("</div><p class=\"muted\">confirmed %d | likely %d | review %d | suppressed %d | risk %d/100</p>", t.confirmed, t.likely, t.review, t.suppressed, a.Risk)
	if len(a.Roadmap) > 0 {
		p("<h3>Fix First</h3><ol>")
		for _, item := range a.Roadmap {
			p("<li><strong>%s</strong> (%s, %d findings, effort %s)<br><span class=\"muted\">%s Impact: %s.</span></li>",
				esc(item.Title), esc(item.Wave), item.Count, esc(item.Effort), esc(item.Why), esc(item.BlastRadius))
		}
		p("</ol>")
	}
	for _, warn := range res.Warnings {
		p("<p class=\"warn\">Warning: %s</p>", esc(warn))
	}
	p("</section>\n")

	p("<section id=\"risk\"><h2>Risk breakdown</h2><table><thead><tr><th>Domain</th><th>Findings</th><th>Risk</th></tr></thead><tbody>")
	for _, d := range a.Domains {
		p("<tr><td>%s</td><td>%d</td><td>%d</td></tr>", esc(string(d.Domain)), d.Findings, d.Risk)
	}
	reach := map[string]int{}
	for _, f := range res.Findings {
		if f.Reachability != "" {
			reach[string(f.Reachability)]++
		}
	}
	keys := make([]string, 0, len(reach))
	for k := range reach {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	p("</tbody></table><p class=\"muted\">Reachability:")
	for _, k := range keys {
		p(" %s %d;", esc(k), reach[k])
	}
	p("</p></section>\n")

	s := res.Surface
	p("<section id=\"surface\"><h2>Attack Surface</h2>")
	if len(s.Entries) == 0 {
		p("<p class=\"muted\">No HTTP, bind, or CLI entry points were discovered.</p>")
	} else {
		p("<p>%d entry points | %d unauthenticated | %d public binds | %d uploads | %d webhooks | %d datastores</p><table><thead><tr><th>Kind</th><th>Location</th><th>Detail</th><th>Auth</th></tr></thead><tbody>",
			len(s.Entries), len(s.Unauth), len(s.Binds), len(s.Uploads), len(s.Webhooks), len(s.Datastores))
		for _, e := range s.Entries {
			p("<tr><td>%s</td><td><code>%s:%d</code></td><td>%s</td><td>%s</td></tr>", esc(e.Kind), esc(e.File), e.Line, esc(e.Detail), esc(e.Auth))
		}
		p("</tbody></table>")
	}
	p("</section>\n")

	p("<section id=\"combos\"><h2>Toxic combinations</h2>")
	cs := combos(res.Findings)
	if len(cs) == 0 {
		p("<p class=\"muted\">No toxic combinations detected.</p>")
	}
	for _, f := range cs {
		p("<div class=\"combo\"><p><span class=\"pill %s\">%s</span> <code>%s</code> <strong>%s</strong></p><p>%s</p><ul>", esc(string(f.Severity)), esc(string(f.Severity)), esc(f.RuleID), esc(f.Title), esc(f.Description))
		for _, ev := range f.Evidence {
			p("<li>%s</li>", esc(ev))
		}
		for _, st := range f.Trace {
			p("<li><code>%s:%d</code> %s</li>", esc(st.File), st.Line, esc(st.Message))
		}
		p("</ul><p class=\"muted\">%s</p></div>", esc(codeframe.Why(f)))
	}
	p("</section>\n")

	p("<section id=\"standards\"><h2>Standards Coverage Matrix: OWASP Top 10 (2025) and CWE</h2><table><thead><tr><th>Category</th><th>Status</th><th>Findings</th></tr></thead><tbody>")
	for _, r := range coverageMatrix(a) {
		p("<tr><td>%s</td><td>%s</td><td>%d</td></tr>", esc(r.ID), esc(r.Status), r.Findings)
	}
	p("</tbody></table></section>\n")

	engines := map[string]bool{}
	for _, f := range res.Findings {
		engines[engineOf(f.RuleID)] = true
	}
	names := make([]string, 0, len(engines))
	for k := range engines {
		names = append(names, k)
	}
	sort.Strings(names)
	p("<section id=\"findings\"><h2>Findings</h2><div class=\"filters\">")
	sel := func(id, label string, values []string) {
		p("<label>%s <select id=\"%s\"><option value=\"\">all</option>", label, id)
		for _, v := range values {
			p("<option>%s</option>", esc(v))
		}
		p("</select></label>")
	}
	sel("f-sev", "Severity", []string{"critical", "high", "medium", "low"})
	sel("f-tier", "Tier", []string{"confirmed", "likely", "review", "suppressed"})
	sel("f-engine", "Engine", names)
	p("<label>Search <input id=\"f-q\" type=\"search\" placeholder=\"rule, file, title\"></label> <span id=\"f-count\" class=\"muted\">%d shown</span></div>", len(res.Findings))
	p("<table class=\"findings\"><thead><tr><th>Severity</th><th>Tier</th><th>Engine</th><th>Finding</th><th>Priority</th></tr></thead>")
	for _, f := range res.Findings {
		search := strings.ToLower(f.RuleID + " " + f.File + " " + f.Title + " " + f.CWE)
		p("<tbody class=\"finding\" data-sev=\"%s\" data-tier=\"%s\" data-engine=\"%s\" data-text=\"%s\">", esc(string(f.Severity)), esc(string(f.Tier)), esc(engineOf(f.RuleID)), esc(search))
		p("<tr><td><span class=\"pill %s\">%s</span></td><td>%s</td><td>%s</td><td><details><summary><code>%s</code> %s <span class=\"muted\">%s:%d</span></summary>",
			esc(string(f.Severity)), esc(string(f.Severity)), esc(string(f.Tier)), esc(engineOf(f.RuleID)), esc(f.RuleID), esc(f.Title), esc(f.File), f.Line)
		if meta := metaLine(f); meta != "" {
			p("<p class=\"muted\">%s</p>", esc(meta))
		}
		p("<pre>%s</pre>", html.EscapeString(codeframe.Render(f, src, codeframe.Options{Width: 96})))
		if len(f.Evidence) > 0 {
			p("<ul>")
			for _, ev := range f.Evidence {
				p("<li>%s</li>", esc(ev))
			}
			p("</ul>")
		}
		if f.FixDiff != "" {
			p("<pre class=\"diff\">%s</pre>", esc(f.FixDiff))
		}
		p("</details></td><td>%d</td></tr></tbody>", f.Priority)
	}
	p("</table></section>\n")
	p("<section><h2>Methodology and limitations</h2><p>%s</p></section>\n", esc(limitations))
	p("<footer>Generated by scanbase %s.</footer>\n<script>%s</script>\n</body></html>\n", Version, htmlJS)
	_, err := io.WriteString(w, noDash.Replace(b.String()))
	return err
}

const htmlJS = `
(function () {
  var ids = ["f-sev", "f-tier", "f-engine", "f-q"];
  var el = ids.map(function (i) { return document.getElementById(i); });
  function apply() {
    var sev = el[0].value, tier = el[1].value, engine = el[2].value, q = el[3].value.toLowerCase(), n = 0;
    document.querySelectorAll("tbody.finding").forEach(function (row) {
      var d = row.dataset;
      var ok = (!sev || d.sev === sev) && (!tier || d.tier === tier) && (!engine || d.engine === engine) && (!q || d.text.indexOf(q) >= 0);
      row.hidden = !ok;
      if (ok) n++;
    });
    document.getElementById("f-count").textContent = n + " shown";
  }
  el.forEach(function (e) { e.addEventListener("input", apply); });
  window.addEventListener("beforeprint", function () {
    document.querySelectorAll("details").forEach(function (d) { d.open = true; });
  });
})();
`

const htmlCSS = `
:root { color-scheme: light dark; --bg:#fff; --fg:#17212b; --muted:#5b6b79; --card:#f4f6f8; --line:#d8dee4; }
@media (prefers-color-scheme: dark) { :root { --bg:#0f1419; --fg:#e7ecf1; --muted:#9aa7b2; --card:#182028; --line:#2a3640; } }
* { box-sizing: border-box; }
body { margin:0 auto; max-width:1040px; padding:32px 20px 64px; font:15px/1.5 system-ui,sans-serif; background:var(--bg); color:var(--fg); }
.eyebrow { letter-spacing:.12em; text-transform:uppercase; font-size:12px; color:var(--muted); }
.muted { color:var(--muted); } .warn { color:#b26a00; }
.grade { display:inline-block; min-width:1.4em; text-align:center; border-radius:8px; color:#fff; }
.gA { background:#1f7a4d; } .gB { background:#3d7a1f; } .gC { background:#8a6d12; } .gD { background:#8a4b12; } .gF { background:#8a1f2b; }
.pills { display:flex; gap:8px; flex-wrap:wrap; }
.pill { display:inline-block; padding:1px 9px; border-radius:999px; border:1px solid var(--line); font-size:13px; }
.pill.critical { background:#8a1f2b; color:#fff; } .pill.high { background:#c4432b; color:#fff; } .pill.medium { background:#b98a0c; color:#fff; } .pill.low { background:#2f6fb0; color:#fff; }
table { width:100%; border-collapse:collapse; } th,td { text-align:left; vertical-align:top; padding:6px 8px; border-bottom:1px solid var(--line); }
pre { overflow-x:auto; background:var(--card); padding:12px; border-radius:8px; font-size:12.5px; }
.combo { border-left:4px solid #8a1f2b; background:var(--card); padding:4px 14px; margin:10px 0; border-radius:6px; }
.filters { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:10px; }
summary { cursor:pointer; } code { overflow-wrap:anywhere; }
@media print { body { max-width:none; padding:0; color:#000; background:#fff; } .filters, script { display:none; } tbody.finding { break-inside:avoid; } pre { white-space:pre-wrap; } }
`
