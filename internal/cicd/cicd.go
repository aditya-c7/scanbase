// Package cicd audits GitHub Actions workflows and composite actions.
package cicd

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

// Match reports whether rel is a workflow or action definition.
func Match(rel string) bool {
	ext := path.Ext(rel)
	if ext != ".yml" && ext != ".yaml" {
		return false
	}
	base := path.Base(rel)
	return strings.Contains("/"+rel, "/.github/workflows/") || base == "action.yml" || base == "action.yaml"
}

var (
	reExpr      = regexp.MustCompile(`\$\{\{(.*?)\}\}`)
	reUntrusted = regexp.MustCompile(`(?i)\b(github\.head_ref|github\.event\.(issue\.(title|body)|pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|(comment|review|review_comment)\.body|discussion\.(title|body)|pages(\.\*|\[\d+\])?\.page_name|(commits(\.\*|\[\d+\])?|head_commit)\.(message|author\.(email|name))|workflow_run\.(head_branch|display_title|head_commit\.(message|author\.(email|name))|pull_requests(\.\*|\[\d+\])?\.head\.ref))|tojson\(\s*github(\.event)?\s*\))`)
	reSHA       = regexp.MustCompile(`^([0-9a-f]{40}|sha256:[0-9a-f]{64})$`)
	rePRRef     = regexp.MustCompile(`(?i)github\.event\.pull_request\.(head\.(sha|ref)|merge_commit_sha)|github\.head_ref|github\.event\.workflow_run\.head_(sha|branch)|refs/pull/.+/(head|merge)`)
	reManualPR  = regexp.MustCompile(`(?i)\bgh\s+pr\s+checkout\b|\bgit\s+(fetch|pull)\b[^\n]*(refs/)?pull/[^\s]*/(head|merge)|\bgit\s+(checkout|fetch|switch|merge)\b[^\n]*(pull_request\.head\.|github\.head_ref|workflow_run\.head_)`)
	reExecutes  = regexp.MustCompile(`(?m)(^|[;&|]\s*)\s*(npm\s+(install|i|ci|test|run|build|start)\b|(pnpm|bun)\s+\w+|yarn(\s|$)|pip3?\s+install\s+([^\n]*\s)?(\.|-e|-r)|make(\s|$)|go\s+(test|build|run|generate)\b|cargo\s+\w+|pytest\b|tox\b|poetry\s+install|(\./)?(gradlew|mvnw)\b|mvn\s|(bash|sh|python3?|node)\s+[^-\s]\S*|\./\S+|docker\s+(build|compose))`)
	reCurlPipe  = regexp.MustCompile(`\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`)
	reSecretRef = regexp.MustCompile(`secrets\.([A-Za-z_]\w*)|secrets\[`)
	reAllSecret = regexp.MustCompile(`(?i)tojson\(\s*secrets\s*\)`)
	reEcho      = regexp.MustCompile(`(?m)^\s*(echo|printf)\b[^\n]*\$\{\{\s*secrets\.[^\n]*$`)
)

var privilegedTriggers = []string{"pull_request_target", "workflow_run", "issue_comment", "issues", "discussion", "discussion_comment", "pull_request_review", "pull_request_review_comment"}

var trustedOwners = map[string]bool{"actions": true, "github": true, "aws-actions": true, "azure": true, "google-github-actions": true, "docker": true, "hashicorp": true}

type perms struct {
	declared bool
	writeAll int // line, 0 if absent
	writes   []string
	line     int
}

func parsePerms(n *yaml.Node) perms {
	p, ok := cfgparse.Lookup(n, "permissions")
	if !ok {
		return perms{}
	}
	out := perms{declared: true, line: p.Line}
	if cfgparse.Str(p.Val) == "write-all" {
		out.writeAll = p.Line
	}
	for _, kv := range cfgparse.Pairs(p.Val) {
		if cfgparse.Str(kv.Val) == "write" {
			out.writes = append(out.writes, kv.Key)
		}
	}
	return out
}

func triggers(n *yaml.Node) map[string]int {
	out := map[string]int{}
	p, ok := cfgparse.Lookup(n, "on")
	if !ok {
		return out
	}
	if s := cfgparse.Str(p.Val); s != "" {
		out[s] = p.Line
	}
	for _, it := range cfgparse.Items(p.Val) {
		out[cfgparse.Str(it)] = it.Line
	}
	for _, kv := range cfgparse.Pairs(p.Val) {
		out[kv.Key] = kv.Line
	}
	return out
}

type workflow struct {
	f          cfgparse.File
	on         map[string]int
	privileged string // first privileged trigger name
	out        []finding.Finding
}

func (w *workflow) add(line int, job, rule string, sev finding.Severity, conf finding.Confidence, cwe, title, desc, fix string) {
	fd := w.f.Issue(line, rule, sev, conf, finding.CatCICD, cwe, title, desc, fix)
	// The job name is the unit attack-path combos join on.
	fd.EnclosingSymbol = job
	if job != "" {
		fd.Evidence = append(fd.Evidence, "job: "+job)
	}
	w.out = append(w.out, fd)
}

type pin struct {
	uses string
	line int
}

// Analyze audits one workflow or action file.
func Analyze(f cfgparse.File) []finding.Finding {
	docs := cfgparse.Docs(f.Content)
	if len(docs) == 0 {
		var n yaml.Node
		if err := yaml.Unmarshal(f.Content, &n); err != nil {
			// Say so rather than pass silently.
			return []finding.Finding{f.Issue(1, "gha.unparsable-workflow", finding.SeverityLow, finding.ConfidenceMedium, finding.CatCICD, "", "Workflow is not valid YAML and was not audited", err.Error(), "Fix the syntax, then scan again.")}
		}
		return nil
	}
	root := docs[0]
	w := &workflow{f: f, on: triggers(root)}
	for _, t := range privilegedTriggers {
		if _, ok := w.on[t]; ok {
			w.privileged = t
			break
		}
	}
	top := parsePerms(root)
	if top.writeAll > 0 {
		w.writeAll(top.writeAll, "")
	}
	var lowPins []pin
	missing, missingLine := false, 0
	jobs := cfgparse.Pairs(cfgparse.Get(root, "jobs"))
	// Composite actions have their steps under runs.
	if runs := cfgparse.Get(root, "runs"); len(jobs) == 0 && runs != nil {
		jobs = []cfgparse.Pair{{Key: "composite", Line: 1, Val: runs}}
	}
	for _, j := range jobs {
		w.job(j, top, &lowPins)
		if cfgparse.Get(root, "jobs") != nil && !top.declared && !parsePerms(j.Val).declared {
			if !missing {
				missingLine = j.Line
			}
			missing = true
		}
	}
	if missing {
		sev := finding.SeverityLow
		if _, ok := w.on["pull_request"]; ok {
			sev = finding.SeverityMedium
		}
		if w.privileged != "" {
			sev = finding.SeverityHigh
		}
		w.add(missingLine, "", "gha.permissions-missing", sev, finding.ConfidenceMedium, "CWE-276", "Workflow does not declare token permissions", "The GITHUB_TOKEN inherits the repository default, which can be read/write.", "Add a top-level permissions block with contents: read, then grant per job.")
	}
	if _, ok := w.on["pull_request_target"]; ok || w.on["workflow_run"] > 0 || w.on["issue_comment"] > 0 {
		covered := false
		for _, x := range w.out {
			covered = covered || x.RuleID == "gha.pwn-request-checkout"
		}
		if !covered {
			line := w.on["pull_request_target"] + w.on["workflow_run"]
			if line == 0 {
				line = w.on["issue_comment"]
			}
			sev := finding.SeverityLow
			if len(top.writes) > 0 || top.writeAll > 0 || reSecretRef.Match(f.Content) {
				sev = finding.SeverityMedium
			}
			w.add(line, "", "gha.dangerous-trigger", sev, finding.ConfidenceMedium, "CWE-269", "Privileged workflow trigger", "This trigger runs with the base repository's token and secrets while outsiders control the event.", "Prefer pull_request, or keep permissions minimal and never touch untrusted content.")
		}
	}
	if len(lowPins) > 0 {
		var names []string
		for _, p := range lowPins {
			names = append(names, fmt.Sprintf("%s (line %d)", p.uses, p.line))
		}
		w.add(lowPins[0].line, "", "gha.unpinned-action", finding.SeverityLow, finding.ConfidenceHigh, "CWE-829", fmt.Sprintf("%d action(s) pinned to a mutable ref", len(lowPins)), "Tags and branches can be moved: "+strings.Join(names, ", "), "Pin to a full commit SHA with a version comment.")
	}
	return w.out
}

func (w *workflow) writeAll(line int, job string) {
	sev := finding.SeverityHigh
	if w.privileged != "" {
		sev = finding.SeverityCritical
	}
	w.add(line, job, "gha.permissions-write-all", sev, finding.ConfidenceHigh, "CWE-250", "Workflow grants write-all permissions", "Every scope of the GITHUB_TOKEN is writable.", "Replace write-all with the minimal scopes each job needs.")
}

// runLine maps a byte offset inside a run scalar to a file line.
func runLine(n *yaml.Node, off int) int {
	line := n.Line + strings.Count(n.Value[:off], "\n")
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		line++
	}
	return line
}

func stripShellComments(s string) string {
	b := []byte(s)
	off := 0
	for _, l := range strings.SplitAfter(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			for i := off; i < off+len(l); i++ {
				if b[i] != '\n' {
					b[i] = ' '
				}
			}
		}
		off += len(l)
	}
	return string(b)
}

func (w *workflow) job(j cfgparse.Pair, top perms, lowPins *[]pin) {
	name := j.Key
	jp := parsePerms(j.Val)
	if jp.writeAll > 0 {
		w.writeAll(jp.writeAll, name)
	}
	eff := top
	if jp.declared {
		eff = jp
	}
	// Record what the job can reach, for severity and combos.
	var raw strings.Builder
	if b, err := yaml.Marshal(j.Val); err == nil {
		raw.Write(b)
	}
	hasSecrets := false
	for _, m := range reSecretRef.FindAllStringSubmatch(raw.String(), -1) {
		if m[1] != "GITHUB_TOKEN" {
			hasSecrets = true
		}
	}
	if reAllSecret.MatchString(raw.String()) {
		hasSecrets = true
	}
	write := eff.writeAll > 0 || len(eff.writes) > 0
	start := len(w.out)
	defer func() {
		for i := start; i < len(w.out); i++ {
			switch {
			case write:
				w.out[i].Evidence = append(w.out[i].Evidence, "token: write")
			case !eff.declared:
				w.out[i].Evidence = append(w.out[i].Evidence, "token: permissions not declared")
			}
			if hasSecrets {
				w.out[i].Evidence = append(w.out[i].Evidence, "job holds secrets")
			}
		}
	}()

	if w.privileged != "" && eff.writeAll == 0 {
		var broad []string
		for _, s := range eff.writes {
			if s == "contents" || s == "actions" || s == "packages" {
				broad = append(broad, s)
			}
		}
		if len(broad) > 0 {
			w.add(eff.line, name, "gha.permissions-broad-write", finding.SeverityMedium, finding.ConfidenceMedium, "CWE-250", "Write scopes on a privileged-trigger job", "Writable on an outsider-triggered job: "+strings.Join(broad, ", "), "Drop write scopes that are not required.")
		}
	}

	if ro, ok := cfgparse.Lookup(j.Val, "runs-on"); ok {
		labels := cfgparse.Str(ro.Val)
		for _, it := range cfgparse.Items(ro.Val) {
			labels += " " + cfgparse.Str(it)
		}
		outsider := w.on["pull_request"] > 0 || w.on["pull_request_target"] > 0 || w.on["issue_comment"] > 0
		if strings.Contains(labels, "self-hosted") && outsider {
			sev := finding.SeverityMedium
			if w.privileged != "" {
				sev = finding.SeverityHigh
			}
			w.add(ro.Line, name, "gha.self-hosted-pr", sev, finding.ConfidenceMedium, "CWE-250", "Self-hosted runner reachable from pull requests", "On a public repository outsiders can run code on a persistent host. Repository visibility is unknown offline.", "Use GitHub-hosted or ephemeral runners and require approval for outside contributors.")
		}
	}
	// Reusable workflow call.
	if u, ok := cfgparse.Lookup(j.Val, "uses"); ok {
		w.pinning(cfgparse.Str(u.Val), u.Line, name, hasSecrets, lowPins)
	}

	// Job-level env is visible to every step.
	untrustedEnv := map[string]bool{}
	collectEnv := func(n *yaml.Node) {
		for _, kv := range cfgparse.Pairs(cfgparse.Get(n, "env")) {
			v := cfgparse.Str(kv.Val)
			if reUntrusted.MatchString(v) {
				untrustedEnv[kv.Key] = true
			}
			if reAllSecret.MatchString(v) {
				w.tojson(kv.Line, name)
			}
		}
	}
	collectEnv(j.Val)

	checkoutLine, pinnedOld, optOut, executedLine := 0, false, false, 0
	persisted, downloaded := 0, false
	for _, st := range cfgparse.Items(cfgparse.Get(j.Val, "steps")) {
		collectEnv(st)
		usesPair, hasUses := cfgparse.Lookup(st, "uses")
		uses := cfgparse.Str(usesPair.Val)
		with := cfgparse.Get(st, "with")
		action, ref, _ := strings.Cut(uses, "@")
		lower := strings.ToLower(action)
		if hasUses {
			w.pinning(uses, usesPair.Line, name, hasSecrets, lowPins)
			if checkoutLine > 0 && strings.HasPrefix(uses, "./") && executedLine == 0 {
				executedLine = usesPair.Line
			}
		}
		for _, kv := range cfgparse.Pairs(with) {
			v := cfgparse.Str(kv.Val)
			if reAllSecret.MatchString(v) {
				w.tojson(kv.Line, name)
			}
			if kv.Key == "build-args" && reSecretRef.MatchString(v) {
				w.add(kv.Line, name, "gha.secret-build-arg", finding.SeverityMedium, finding.ConfidenceMedium, "CWE-532", "Secret passed as a Docker build argument", "Build arguments are stored in image history.", "Use BuildKit secret mounts.")
			}
		}
		if lower == "actions/checkout" {
			if cfgparse.True(cfgparse.Get(with, "allow-unsafe-pr-checkout")) {
				optOut = true
				sev := finding.SeverityHigh
				if w.privileged != "" {
					sev = finding.SeverityCritical
				}
				w.add(cfgparse.Get(with, "allow-unsafe-pr-checkout").Line, name, "gha.unsafe-pr-checkout-optout", sev, finding.ConfidenceHigh, "CWE-829", "checkout protection for fork code is disabled", "allow-unsafe-pr-checkout: true opts out of the fork checkout refusal.", "Remove the opt-out.")
			}
			rf, repo := cfgparse.Str(cfgparse.Get(with, "ref")), cfgparse.Str(cfgparse.Get(with, "repository"))
			if w.privileged != "" && (rePRRef.MatchString(rf) || strings.Contains(repo, "head.repo.full_name")) {
				if n := cfgparse.Get(with, "ref"); n != nil {
					checkoutLine = n.Line
				} else {
					checkoutLine = usesPair.Line
				}
				pinnedOld = reSHA.MatchString(ref)
			}
			if !cfgparse.False(cfgparse.Get(with, "persist-credentials")) {
				persisted = usesPair.Line
			}
		}
		if lower == "actions/upload-artifact" && persisted > 0 {
			p := strings.TrimSpace(cfgparse.Str(cfgparse.Get(with, "path")))
			if p == "." || p == "./" || p == "${{ github.workspace }}" {
				sev := finding.SeverityMedium
				if w.privileged != "" {
					sev = finding.SeverityHigh
				}
				w.add(usesPair.Line, name, "gha.persist-credentials", sev, finding.ConfidenceMedium, "CWE-522", "Checkout credentials can be uploaded in an artifact", "The workspace root is uploaded while checkout keeps the token on disk.", "Set persist-credentials: false and upload narrow paths.")
			}
		}
		if w.on["workflow_run"] > 0 && strings.HasSuffix(lower, "download-artifact") || w.on["workflow_run"] > 0 && strings.HasSuffix(lower, "download-workflow-artifact") {
			downloaded = true
		}

		// Script bodies: run, and the github-script script input.
		type script struct {
			n     *yaml.Node
			shell bool
		}
		var scripts []script
		if n := cfgparse.Get(st, "run"); n != nil {
			scripts = append(scripts, script{n, true})
		}
		if n := cfgparse.Get(with, "script"); n != nil && lower == "actions/github-script" {
			scripts = append(scripts, script{n, false})
		}
		for _, sc := range scripts {
			body := sc.n.Value
			if sc.shell {
				body = stripShellComments(body)
			}
			w.injection(sc.n, body, name)
			if reAllSecret.MatchString(body) {
				w.tojson(sc.n.Line, name)
			}
			if !sc.shell {
				continue
			}
			if m := reCurlPipe.FindStringIndex(body); m != nil {
				w.add(runLine(sc.n, m[0]), name, "gha.curl-pipe-shell", finding.SeverityMedium, finding.ConfidenceHigh, "CWE-494", "Remote script piped to a shell in CI", "The downloaded script runs with the job's token and secrets.", "Download, verify a checksum, then execute.")
			}
			if m := reEcho.FindStringIndex(body); m != nil && !strings.Contains(body[m[0]:m[1]], "|") {
				w.add(runLine(sc.n, m[0]), name, "gha.secret-echo", finding.SeverityMedium, finding.ConfidenceMedium, "CWE-532", "Secret printed to the log", "Masking fails on transformed values.", "Never print secrets; pass them through env.")
			}
			if strings.Contains(body, "docker") && strings.Contains(body, "--build-arg") && reSecretRef.MatchString(body) {
				w.add(sc.n.Line, name, "gha.secret-build-arg", finding.SeverityMedium, finding.ConfidenceMedium, "CWE-532", "Secret passed as a Docker build argument", "Build arguments are stored in image history.", "Use BuildKit secret mounts.")
			}
			for _, line := range strings.Split(body, "\n") {
				if !strings.Contains(line, "GITHUB_ENV") && !strings.Contains(line, "GITHUB_OUTPUT") {
					continue
				}
				tainted := reUntrusted.MatchString(line)
				for v := range untrustedEnv {
					tainted = tainted || regexp.MustCompile(`\$\{?`+regexp.QuoteMeta(v)+`\b`).MatchString(line)
				}
				if tainted {
					w.add(runLine(sc.n, strings.Index(body, line)), name, "gha.github-env-injection", finding.SeverityHigh, finding.ConfidenceHigh, "CWE-94", "Untrusted data written to the workflow environment", "Newlines in the value can set arbitrary variables for later steps.", "Validate against an allowlist before writing to GITHUB_ENV or GITHUB_OUTPUT.")
					break
				}
			}
			if m := reManualPR.FindStringIndex(body); m != nil && w.privileged != "" && checkoutLine == 0 {
				checkoutLine = runLine(sc.n, m[0])
				body = body[m[1]:]
			}
			if checkoutLine > 0 && executedLine == 0 && reExecutes.MatchString(body) {
				executedLine = sc.n.Line
			}
			if downloaded && regexp.MustCompile(`(?m)(^|[;&|]\s*)(bash|sh|source|\.|node|python3?)\s+\S|(^|[;&|]\s*)\./\S|cat\s[^\n]*GITHUB_(ENV|OUTPUT)|chmod\s+\+x`).MatchString(body) {
				w.add(sc.n.Line, name, "gha.workflow-run-artifact", finding.SeverityCritical, finding.ConfidenceMedium, "CWE-829", "Privileged workflow executes an untrusted artifact", "An artifact produced by the triggering run is executed or exported to the environment.", "Treat artifacts as data; validate strictly and never execute them.")
				downloaded = false
			}
		}
	}
	if checkoutLine > 0 {
		sev, desc := finding.SeverityHigh, "A privileged trigger checks out code controlled by the pull request author."
		if executedLine > 0 || optOut || pinnedOld {
			sev = finding.SeverityCritical
		}
		if executedLine > 0 {
			desc += fmt.Sprintf(" The job then executes it (line %d).", executedLine)
		}
		w.add(checkoutLine, name, "gha.pwn-request-checkout", sev, finding.ConfidenceHigh, "CWE-829", "Pwn request: untrusted PR code in a privileged workflow", desc, "Use pull_request, or split into an unprivileged build and a privileged job that never runs PR content.")
		if executedLine > 0 {
			w.out[len(w.out)-1].Evidence = append(w.out[len(w.out)-1].Evidence, "untrusted code executed")
		}
	}
}

func (w *workflow) tojson(line int, job string) {
	w.add(line, job, "gha.secrets-tojson", finding.SeverityHigh, finding.ConfidenceHigh, "CWE-522", "Every repository secret is exposed to the job", "toJSON(secrets) serialises all secrets.", "Pass only the secrets the step needs.")
}

func (w *workflow) injection(n *yaml.Node, body, job string) {
	for _, m := range reExpr.FindAllStringSubmatchIndex(body, -1) {
		expr := body[m[2]:m[3]]
		hit := reUntrusted.FindString(expr)
		if hit == "" {
			continue
		}
		low := strings.ToLower(hit)
		sev := finding.SeverityMedium
		switch {
		case w.privileged != "":
			sev = finding.SeverityCritical
		case w.on["pull_request"] > 0 && (strings.Contains(low, "pull_request") || strings.Contains(low, "head_ref")) || strings.Contains(low, ".body") || strings.Contains(low, "issue."):
			sev = finding.SeverityHigh
		}
		w.add(runLine(n, m[0]), job, "gha.expression-injection", sev, finding.ConfidenceHigh, "CWE-94", "Script injection through a GitHub expression", "${{ "+strings.TrimSpace(expr)+" }} is substituted into the script before it runs, so its author controls the code.", "Assign it to env: and use the quoted shell variable instead.")
	}
}

func (w *workflow) pinning(uses string, line int, job string, hasSecrets bool, low *[]pin) {
	if uses == "" || strings.HasPrefix(uses, "./") {
		return
	}
	if strings.HasPrefix(uses, "docker://") {
		if !strings.Contains(uses, "@sha256:") {
			*low = append(*low, pin{uses, line})
		}
		return
	}
	action, ref, ok := strings.Cut(uses, "@")
	if !ok || reSHA.MatchString(ref) {
		return
	}
	owner, _, _ := strings.Cut(strings.ToLower(action), "/")
	lower := strings.ToLower(action)
	if lower == "tj-actions/changed-files" || owner == "reviewdog" {
		w.add(line, job, "gha.known-compromised-action", finding.SeverityHigh, finding.ConfidenceMedium, "CWE-506", "Action with a known tag compromise, not pinned", uses+" belongs to a project whose tags were moved to malicious commits in March 2025.", "Pin to a verified commit SHA or replace it.")
		return
	}
	branch := ref == "main" || ref == "master" || ref == "develop" || ref == "head" || ref == "HEAD"
	third := !trustedOwners[owner]
	if third && (branch || w.privileged != "" || hasSecrets) {
		w.add(line, job, "gha.unpinned-action", finding.SeverityMedium, finding.ConfidenceHigh, "CWE-829", "Third-party action on a mutable ref: "+uses, "The publisher, or anyone who compromises it, can change what runs.", "Pin to a full commit SHA with a version comment.")
		return
	}
	*low = append(*low, pin{uses, line})
}
