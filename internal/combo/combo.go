// Package combo builds evidence-gated attack paths across code, config, CI and dependencies.
//
// A finding becomes a path node only if it passes Eligible, and two nodes are joined only
// through an explicit edge: the same handler, service, CI job or project.
package combo

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/iac"
	"github.com/aditya-c7/scanbase/internal/surface"
)

// Eligible reports whether a finding is strong enough to be part of a toxic combination.
func Eligible(f finding.Finding) bool {
	switch {
	case f.Category == finding.CatToxic:
		return false
	case f.Tier != finding.TierConfirmed && f.Tier != finding.TierLikely:
		return false
	case f.Tier == finding.TierLikely && f.Confidence == finding.ConfidenceLow:
		return false
	case f.Severity == finding.SeverityLow:
		return false
	case strings.HasSuffix(f.RuleID, "entropy") || strings.HasPrefix(f.RuleID, "secret.history.") || strings.HasPrefix(f.RuleID, "secret.generic"):
		return false
	}
	switch f.RuleID {
	case "supply.typosquat", "supply.lockfile-drift", "supply.missing-lockfile":
		return false
	}
	switch f.Reachability {
	case finding.ReachUnreachable, finding.ReachTestOnly, finding.ReachDevOnly:
		return false
	}
	return !f.Dev && !cfgparse.NonProduction(f.File)
}

type builder struct {
	surf surface.Report
	svcs []iac.Service
	fs   []finding.Finding // eligible nodes, sorted
	out  []finding.Finding
	seen map[string]bool
}

// Find correlates findings, the attack surface and deployable services.
func Find(all []finding.Finding, surf surface.Report, services ...iac.Service) []finding.Finding {
	b := &builder{surf: surf, svcs: services, seen: map[string]bool{}}
	for _, f := range all {
		if Eligible(f) {
			b.fs = append(b.fs, f)
		}
	}
	sort.SliceStable(b.fs, func(i, j int) bool {
		x, y := b.fs[i], b.fs[j]
		if x.Severity.Rank() != y.Severity.Rank() {
			return x.Severity.Rank() > y.Severity.Rank()
		}
		if x.Tier != y.Tier {
			return x.Tier == finding.TierConfirmed
		}
		return x.Key() < y.Key()
	})
	b.unauthInjection()
	b.reachableCVE()
	b.publicSecret()
	b.datastore()
	b.ci()
	b.containers()
	b.routeRules()
	b.installUnpinned()
	return b.out
}

// node is one evidence line of a path.
type node struct {
	kind string
	text string
	file string
	line int
}

func fnode(kind string, f finding.Finding) node {
	return node{kind, fmt.Sprintf("%s (%s/%s)", f.RuleID, f.Tier, f.Confidence), f.File, f.Line}
}

func snode(kind string, e surface.Entry) node { return node{kind, e.Detail, e.File, e.Line} }

func (b *builder) emit(rule, title, desc, cwe, fix, link string, sev finding.Severity, strong bool, anchor finding.Finding, nodes ...node) {
	key := rule + "|" + anchor.File + "|" + fmt.Sprint(anchor.Line)
	if b.seen[key] {
		return
	}
	b.seen[key] = true
	conf, tier := finding.ConfidenceHigh, finding.TierConfirmed
	if !strong {
		conf, tier = finding.ConfidenceMedium, finding.TierLikely
	}
	f := finding.Finding{
		RuleID: rule, Title: title, Description: desc, Severity: sev, Confidence: conf, Tier: tier,
		Category: finding.CatToxic, CWE: cwe, Remediation: fix, Reachability: finding.ReachReachable,
		File: anchor.File, Line: anchor.Line, Snippet: anchor.Snippet, EnclosingSymbol: anchor.EnclosingSymbol,
	}
	for i, n := range nodes {
		f.Evidence = append(f.Evidence, fmt.Sprintf("[%s] %s at %s:%d", n.kind, n.text, n.file, n.line))
		kind := finding.TracePropagation
		if i == 0 {
			kind = finding.TraceSource
		} else if i == len(nodes)-1 {
			kind = finding.TraceSink
		}
		f.Trace = append(f.Trace, finding.TraceStep{File: n.file, Line: n.line, Kind: kind, Message: n.kind + ": " + n.text})
	}
	f.Evidence = append(f.Evidence, "link: "+link)
	b.out = append(b.out, f)
}

func confirmed(fs ...finding.Finding) bool {
	for _, f := range fs {
		if f.Tier != finding.TierConfirmed {
			return false
		}
	}
	return true
}

func isRCE(f finding.Finding) bool {
	id := f.RuleID
	return f.Category == finding.CatCMDi || strings.Contains(id, ".eval") || strings.Contains(id, "child-process") ||
		strings.Contains(id, "pickle") || strings.HasSuffix(id, ".exec") || strings.Contains(id, "shell-true") || strings.Contains(id, "new-function")
}

func isInjection(f finding.Finding) bool {
	if f.Category == finding.CatSecret || f.Category == finding.CatDependency || f.Category == finding.CatSupply {
		return false
	}
	switch f.Category {
	case finding.CatSQLi, finding.CatSSRF, finding.CatPath:
		return true
	}
	return isRCE(f) || strings.Contains(f.RuleID, "sql")
}

// publicEntries are unauthenticated handlers in a project with a deployment signal.
func (b *builder) publicEntries() []surface.Entry {
	var out []surface.Entry
	for _, e := range b.surf.Unauth {
		if _, ok := b.surf.Exposure(e.File); ok && e.Public && !cfgparse.NonProduction(e.File) {
			out = append(out, e)
		}
	}
	return out
}

func inHandler(e surface.Entry, f finding.Finding) bool {
	if e.Contains(f.File, f.Line) {
		return true
	}
	for _, t := range f.Trace {
		if t.Kind == finding.TraceSource && e.Contains(t.File, t.Line) {
			return true
		}
	}
	return false
}

func (b *builder) unauthInjection() {
	for _, e := range b.publicEntries() {
		for _, f := range b.fs {
			if !isInjection(f) || !inHandler(e, f) {
				continue
			}
			sev, strong := finding.SeverityCritical, confirmed(f) && f.Confidence == finding.ConfidenceHigh
			if !strong {
				sev = finding.SeverityHigh
			}
			x, _ := b.surf.Exposure(e.File)
			cwe := f.CWE
			if cwe == "" {
				cwe = "CWE-74"
			}
			b.emit("combo.unauth-injection", "Unauthenticated public route reaches an injection sink",
				e.Detail+" needs no authentication (CWE-306) and its handler contains "+f.Title+".",
				cwe, "Require authentication on the route or fix the sink.", "same-handler", sev, strong, f,
				snode("exposure", x), snode("entry", e), fnode("weakness", f))
			break // one path per route
		}
	}
}

func isCVE(f finding.Finding) bool {
	return strings.HasPrefix(f.RuleID, "osv.") && (f.Severity == finding.SeverityCritical || f.Severity == finding.SeverityHigh) &&
		f.Reachability == finding.ReachReachable // KEV alone is not enough: the code must use it
}

func importOnlyCVE(f finding.Finding) bool {
	for _, e := range f.Evidence {
		if strings.Contains(e, "imported by prod code") {
			return true
		}
	}
	return strings.Contains(f.Description, "imported")
}

func (b *builder) reachableCVE() {
	done := map[string]bool{}
	for _, f := range b.fs {
		if !isCVE(f) {
			continue
		}
		x, ok := b.surf.Exposure(f.File)
		p := b.surf.Service(f.File)
		if !ok || done[p] {
			continue
		}
		done[p] = true
		sev, strong := finding.SeverityHigh, confirmed(f)
		if strong {
			sev = finding.SeverityCritical
		}
		if importOnlyCVE(f) {
			sev, strong = finding.SeverityHigh, false
		}
		b.emit("combo.public-reachable-cve", "Public app ships a reachable critical or high CVE",
			"The exposed service depends on "+f.Title+".", "CWE-1395", "Upgrade the dependency.", "same service "+p,
			sev, strong, f, snode("exposure", x), fnode("vulnerability", f))
	}
}

func providerSecret(f finding.Finding) bool {
	return f.Category == finding.CatSecret && strings.HasPrefix(f.RuleID, "secret.")
}

func served(file string) bool {
	p := "/" + filepath.ToSlash(file)
	return strings.Contains(p, "/public/") || strings.Contains(p, "/static/")
}

func (b *builder) publicSecret() {
	const title = "Secret reachable by outsiders"
	const fix = "Rotate the secret and remove it from anything that is served or shipped."
	for _, f := range b.fs {
		x, ok := b.surf.Exposure(f.File)
		if !ok {
			continue
		}
		switch {
		case f.RuleID == "web.public-env-secret":
			b.emit("combo.public-secret", title, "A secret is bundled into the client of a deployed app.", "CWE-798", fix, "client bundle of the deployed project", finding.SeverityCritical, confirmed(f), f, snode("exposure", x), fnode("secret", f))
		case providerSecret(f) && served(f.File):
			b.emit("combo.public-secret", title, "A provider secret sits in a directory the app serves.", "CWE-538", fix, "served static directory", finding.SeverityCritical, confirmed(f), f, snode("exposure", x), fnode("secret", f))
		case f.RuleID == "docker.copy-all-leaks-env":
			for _, s := range b.fs {
				if providerSecret(s) && path.Dir(filepath.ToSlash(s.File)) == path.Dir(filepath.ToSlash(f.File)) {
					b.emit("combo.public-secret", title, "A provider secret is baked into the image of a deployed app.", "CWE-538", fix, "COPY of the build context without an ignore rule", finding.SeverityHigh, false, s, snode("exposure", x), fnode("image", f), fnode("secret", s))
					break
				}
			}
		}
	}
}

func sameService(f finding.Finding, file, name string) bool {
	return f.File == file && f.EnclosingSymbol == name
}

func (b *builder) datastore() {
	for _, p := range b.fs {
		if p.RuleID != "compose.db-exposed" {
			continue
		}
		for _, a := range b.fs {
			if (a.RuleID == "compose.db-no-auth" || a.RuleID == "compose.default-creds") && sameService(a, p.File, p.EnclosingSymbol) {
				b.emit("combo.exposed-datastore-noauth", "Public datastore with no real authentication",
					"Service "+p.EnclosingSymbol+" publishes its port to every interface and accepts trivial or no credentials.",
					"CWE-306", "Bind the port to 127.0.0.1.", "same service "+p.EnclosingSymbol, finding.SeverityCritical, confirmed(p, a), p,
					fnode("exposure", p), fnode("weakness", a))
				break
			}
		}
	}
}

func has(f finding.Finding, ev string) bool {
	for _, e := range f.Evidence {
		if e == ev {
			return true
		}
	}
	return false
}

func (b *builder) ci() {
	for _, f := range b.fs {
		privileged := f.RuleID == "gha.pwn-request-checkout" && has(f, "untrusted code executed")
		// Critical severity on an injection means the trigger is privileged.
		injected := f.RuleID == "gha.expression-injection" && f.Severity == finding.SeverityCritical
		if !privileged && !injected {
			continue
		}
		loot := has(f, "token: write") || has(f, "job holds secrets")
		if !loot && !has(f, "token: permissions not declared") {
			continue
		}
		sev := finding.SeverityCritical
		if !loot {
			sev = finding.SeverityHigh
		}
		var p []string
		for _, e := range []string{"token: write", "job holds secrets", "token: permissions not declared"} {
			if has(f, e) {
				p = append(p, e)
			}
		}
		priv := node{"privilege", strings.Join(p, ", "), f.File, f.Line}
		rule, title, cwe := "combo.ci-pwn-request-privileged", "Outsider code runs in CI with repository privileges", "CWE-829"
		if injected {
			rule, title, cwe = "combo.ci-injection-privileged", "Outsider text becomes CI code with repository privileges", "CWE-94"
		}
		b.emit(rule, title, "A pull request or comment from an outsider can take over this job.", cwe,
			"Break the trigger: use pull_request, or remove the untrusted input.", "same workflow job "+f.EnclosingSymbol, sev, loot, f,
			fnode("entry", f), priv)
	}
}

// hostPrivilege returns a finding that gives a service control of its host.
func (b *builder) hostPrivilege(s iac.Service) (finding.Finding, bool) {
	for _, f := range b.fs {
		if !sameService(f, s.File, s.Name) {
			continue
		}
		switch f.RuleID {
		case "compose.docker-sock", "compose.privileged", "k8s.privileged":
			return f, true
		case "k8s.hostpath-sensitive":
			if f.Severity == finding.SeverityCritical {
				return f, true
			}
		}
	}
	return finding.Finding{}, false
}

func (b *builder) containers() {
	// Findings carry relative paths after Relativize; services carry the original ones.
	svcs := append([]iac.Service(nil), b.svcs...)
	for i := range svcs {
		svcs[i].File = svcs[i].Rel
	}
	for _, s := range svcs {
		if !s.Public || cfgparse.NonProduction(s.Rel) {
			continue
		}
		exposure := node{"exposure", "service " + s.Name + " is published", s.Rel, s.Line}
		priv, hasPriv := b.hostPrivilege(s)
		if hasPriv {
			rule := "combo.privileged-exposed-app"
			if strings.Contains(priv.RuleID, "sock") || strings.Contains(priv.RuleID, "hostpath") {
				rule = "combo.docker-sock-exposed-app"
			}
			b.emit(rule, "Exposed container can take over its host",
				"Service "+s.Name+" is reachable from outside and holds host-level privilege.", "CWE-250",
				"Remove the privilege or stop publishing the service.", "same service "+s.Name, finding.SeverityCritical, confirmed(priv), priv,
				exposure, fnode("privilege", priv))
		}
		if s.Dockerfile == "" {
			continue
		}
		for _, f := range b.fs {
			if filepath.ToSlash(f.File) != s.Dockerfile || (f.RuleID != "docker.missing-user" && f.RuleID != "docker.user-root") {
				continue
			}
			project := b.surf.Projects.Of(s.Dockerfile)
			var weak *finding.Finding
			for i := range b.fs {
				w := b.fs[i]
				if b.surf.Projects.Of(w.File) == project && (isCVE(w) || isRCE(w) && confirmed(w)) {
					weak = &b.fs[i]
					break
				}
			}
			switch {
			case hasPriv:
				b.emit("combo.root-container-exposed", "Exposed root container with host privilege", "The container runs as root and is published.", "CWE-250", "Add a non-root USER.", "compose builds "+s.Dockerfile, finding.SeverityCritical, confirmed(f, priv), f, exposure, fnode("privilege", f), fnode("privilege", priv))
			case weak != nil:
				b.emit("combo.root-container-exposed", "Exposed root container with an exploitable weakness", "A compromise of the app starts as root.", "CWE-250", "Add a non-root USER and fix the weakness.", "compose builds "+s.Dockerfile, finding.SeverityHigh, confirmed(f, *weak), f, exposure, fnode("privilege", f), fnode("weakness", *weak))
			}
		}
	}
}

func (b *builder) routeRules() {
	jwtDone := map[string]bool{}
	for _, f := range b.fs {
		x, exposed := b.surf.Exposure(f.File)
		if !exposed {
			continue
		}
		switch f.RuleID {
		case "web.debug-endpoint", "web.env-dump-endpoint", "web.debug-mode":
			if f.RuleID == "web.debug-endpoint" && !b.sensitiveDebug(f) {
				break
			}
			sev := finding.SeverityHigh
			if f.RuleID != "web.debug-endpoint" && f.Severity.Rank() >= finding.SeverityHigh.Rank() {
				sev = finding.SeverityCritical
			}
			b.emit("combo.unauth-debug", "Deployed app exposes a debug surface", f.Title+".", "CWE-489", "Remove the debug surface.", "same route in a deployed project", sev, confirmed(f), f, snode("exposure", x), fnode("admin", f))
		case "web.webhook-no-verify":
			for _, e := range b.publicEntries() {
				if e.File == filepath.ToSlash(f.File) && e.Line == f.Line && e.Mutates {
					b.emit("combo.webhook-forge-side-effect", "Forged webhook changes state", e.Detail+" trusts unsigned events and writes data.", "CWE-345", "Verify the signature first.", "same-handler", finding.SeverityHigh, false, f, snode("exposure", x), snode("entry", e), fnode("weakness", f))
				}
			}
		}
		if f.Category != finding.CatJWT || jwtDone[b.surf.Service(f.File)] {
			continue
		}
		for _, e := range b.publicEntries() {
			d := strings.ToLower(e.Path)
			if b.surf.Service(e.File) == b.surf.Service(f.File) && (strings.Contains(d, "login") || strings.Contains(d, "auth") || strings.Contains(d, "session") || strings.Contains(d, "token")) {
				sev := finding.SeverityHigh
				if strings.Contains(f.RuleID, "alg-none") || strings.Contains(f.RuleID, "unverified") {
					sev = finding.SeverityCritical
				}
				jwtDone[b.surf.Service(f.File)] = true
				b.emit("combo.weak-jwt-auth", "Forgeable tokens behind a public auth route", f.Title+".", "CWE-347", "Use a secret from the environment and verify signatures.", "same service", sev, confirmed(f), f, snode("entry", e), fnode("weakness", f))
				break
			}
		}
	}
}

// sensitiveDebug requires a real capability behind a debug route, not just its name.
func (b *builder) sensitiveDebug(f finding.Finding) bool {
	if strings.HasPrefix(f.Title, "pprof") || strings.Contains(f.Snippet, "actuator/") {
		return true
	}
	for _, e := range b.publicEntries() {
		if e.File == filepath.ToSlash(f.File) && e.Line == f.Line {
			return e.Mutates
		}
	}
	return false
}

func (b *builder) installUnpinned() {
	for _, f := range b.fs {
		if f.RuleID != "supply.install-script" || f.Severity.Rank() < finding.SeverityHigh.Rank() {
			continue
		}
		for _, n := range b.fs {
			if n.RuleID == "supply.non-registry" && path.Dir(filepath.ToSlash(n.File)) == path.Dir(filepath.ToSlash(f.File)) {
				b.emit("combo.install-unpinned", "Install script plus a dependency outside the registry", "Code runs at install time and a dependency can change without a release.", "CWE-829", "Pin the dependency and review the script.", "same manifest", finding.SeverityHigh, confirmed(f, n), f, fnode("weakness", f), fnode("dependency", n))
				return
			}
		}
	}
}
