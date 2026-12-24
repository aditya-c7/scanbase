package polyglot

import (
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	ir "github.com/aditya-c7/scanbase/internal/taintir"
)

var (
	sinkSQL       = ir.Sink{Class: ir.SanSQL, RuleID: "js.sql-interp", Title: "SQL built from dynamic input", Description: "Query text is assembled from data instead of bound parameters.", Severity: finding.SeverityCritical, Category: finding.CatSQLi, CWE: "CWE-89", Remediation: "Use placeholders and pass values as bind parameters.", Role: "query-text"}
	sinkCmd       = ir.Sink{Class: ir.SanShell, RuleID: "js.child-process", Title: "shell command built from dynamic input", Description: "A shell interprets metacharacters in this command.", Severity: finding.SeverityCritical, Category: finding.CatCMDi, CWE: "CWE-78", Remediation: "Use execFile or spawn with an argument array and no shell.", Role: "shell-string"}
	sinkEval      = ir.Sink{Class: ir.SanCode, RuleID: "js.eval", Title: "eval() executes dynamic code", Description: "eval on attacker-controlled strings is remote code execution.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Parse data with JSON.parse or a dedicated parser.", Role: "code"}
	sinkFunc      = ir.Sink{Class: ir.SanCode, RuleID: "js.new-function", Title: "new Function() compiles dynamic code", Description: "new Function is equivalent to eval.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Avoid dynamic function construction.", Role: "code"}
	sinkSSRF      = ir.Sink{Class: ir.SanSSRF, RuleID: "js.ssrf", Title: "SSRF via tainted URL", Description: "Request data controls where the server connects.", Severity: finding.SeverityHigh, Category: finding.CatSSRF, CWE: "CWE-918", Remediation: "Allow-list the scheme and hostname before fetching.", Role: "url"}
	sinkPath      = ir.Sink{Class: ir.SanPath, RuleID: "js.path", Title: "path traversal", Description: "Request data selects a file path.", Severity: finding.SeverityHigh, Category: finding.CatPath, CWE: "CWE-22", Remediation: "Resolve against a base directory and check the result starts with it.", Role: "path"}
	sinkXSS       = ir.Sink{Class: ir.SanHTML, RuleID: "js.xss", Title: "reflected cross-site scripting", Description: "Request data is written into an HTML response unescaped.", Severity: finding.SeverityHigh, Category: finding.CatXSS, CWE: "CWE-79", Remediation: "Escape output or respond with JSON.", Role: "response"}
	sinkHTML      = ir.Sink{Class: ir.SanHTML, RuleID: "js.dangerous-html", Title: "raw HTML injection sink", Description: "Unsanitized HTML leads to XSS.", Severity: finding.SeverityHigh, Category: finding.CatXSS, CWE: "CWE-79", Remediation: "Sanitize with DOMPurify or render text nodes.", Role: "html"}
	sinkRedirect  = ir.Sink{Class: ir.SanRedirect, RuleID: "js.redirect", Title: "open redirect", Description: "Request data chooses the redirect destination.", Severity: finding.SeverityMedium, Category: finding.CatRedirect, CWE: "CWE-601", Remediation: "Allow only same-origin relative paths or an allow-list of hosts.", Role: "url"}
	sinkNoSQL     = ir.Sink{Class: ir.SanNoSQL, RuleID: "js.nosql-injection", Title: "NoSQL operator injection", Description: "A request object can smuggle query operators such as $ne.", Severity: finding.SeverityHigh, Category: finding.CatSQLi, CWE: "CWE-943", Remediation: "Coerce fields with String() or validate with a schema.", Role: "filter"}
	sinkProto     = ir.Sink{Class: ir.SanCode, RuleID: "js.prototype-pollution", Title: "prototype pollution via deep merge", Description: "Deep merging request data can modify Object.prototype.", Severity: finding.SeverityHigh, Category: finding.CatPolyglot, CWE: "CWE-1321", Remediation: "Validate keys or use a schema before merging.", Role: "merge-source"}
	sinkJWTSecret = ir.Sink{RuleID: "js.jwt-hardcoded-secret", Title: "hardcoded JWT secret", Description: "A literal signing secret lets anyone with the source forge tokens.", Severity: finding.SeverityHigh, Category: finding.CatJWT, CWE: "CWE-321", Remediation: "Load the secret from a secret store."}
	sinkJWTNone   = ir.Sink{RuleID: "js.jwt-alg-none", Title: "JWT algorithm none accepted", Description: "Unsigned tokens are accepted.", Severity: finding.SeverityCritical, Category: finding.CatJWT, CWE: "CWE-347", Remediation: "Pin a signing algorithm."}
	sinkWeakHash  = ir.Sink{RuleID: "js.weak-password-hash", Title: "fast hash used for a password", Description: "MD5 and SHA-1 are trivially brute forced.", Severity: finding.SeverityHigh, Category: finding.CatCrypto, CWE: "CWE-916", Remediation: "Use bcrypt, scrypt or argon2."}
)

var (
	reTokenName = regexp.MustCompile(`(?i)(token|secret|passw|otp|nonce|session|apikey|api_key|resetcode)`)
	reDBName    = regexp.MustCompile(`(?i)(^|\.)(db|pool|client|conn|connection|knex|sequelize|prisma|cursor|database|pg|mysql|sql|sqlite|datasource|em|queryrunner)\w*(\(\))?$`)
	reSQLText   = regexp.MustCompile(`(?is)\b(select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from|drop\s+table|select\s+\*|where\s+\w+\s*(=|like|in)\b|order\s+by)`)
)

type jsModel struct{}

var jsGlobals = map[string]bool{"JSON": true, "Math": true, "console": true, "Object": true, "Array": true, "String": true, "Number": true, "Boolean": true, "Date": true, "Promise": true, "process": true, "window": true, "document": true, "location": true, "globalThis": true, "Buffer": true, "URL": true, "URLSearchParams": true, "module": true, "exports": true, "fs": true, "path": true, "crypto": true}

var remotePrefixes = []string{
	"req.query", "req.body", "req.params", "req.headers", "req.cookies", "req.url", "req.originalUrl", "req.path", "req.hostname", "req.files", "req.file",
	"request.query", "request.body", "request.params", "request.headers", "request.cookies", "request.url", "request.nextUrl",
	"ctx.query", "ctx.params", "ctx.request", "ctx.req", "event.body", "event.queryStringParameters", "event.pathParameters",
	"location.search", "location.hash", "location.href", "window.location", "document.location", "document.referrer", "document.URL",
}

func hasPathPrefix(path, p string) bool {
	return path == p || (strings.HasPrefix(path, p) && len(path) > len(p) && path[len(p)] == '.')
}

func (jsModel) Source(path string) (ir.Trust, string, bool) {
	for _, p := range remotePrefixes {
		if hasPathPrefix(path, p) {
			return ir.TrustRemote, "untrusted " + p, true
		}
	}
	if hasPathPrefix(path, "process.env") || hasPathPrefix(path, "process.argv") {
		return ir.TrustOperator, "operator input " + path, true
	}
	if jsGlobals[path] {
		return ir.TrustNone, "", true
	}
	return ir.TrustNone, "", false
}

func joinArgs(args []ir.Val) ir.Val {
	out := ir.Val{Const: true, Safe: ir.SanAll}
	for i, a := range args {
		if i == 0 {
			out = a
		} else {
			out = ir.Join(out, a)
		}
	}
	out.Built = true
	out.Type, out.Fields = "", nil
	return out
}

func clean(v ir.Val, s ir.San) (ir.Val, bool) {
	v.Safe |= s
	v.Type, v.Fields = "", nil
	return v, true
}

func oneOf(s string, list ...string) bool {
	for _, l := range list {
		if s == l {
			return true
		}
	}
	return false
}

func (m jsModel) Call(e *ir.Engine, c *ir.Call) (ir.Val, bool) {
	name, method, a0 := c.Name, c.Method, c.Arg(0)
	root := name
	if i := strings.IndexByte(root, '.'); i >= 0 {
		root = root[:i]
	}
	recv := c.Recv.Type

	// request body readers
	if oneOf(root, "c", "ctx") && oneOf(name, root+".req.query", root+".req.param", root+".req.header", root+".req.json", root+".req.parseBody", root+".req.formData", root+".req.text", root+".req.queries") ||
		oneOf(name, "request.json", "request.formData", "request.text", "req.json", "req.formData", "req.text") {
		return e.Source(ir.TrustRemote, "untrusted request "+method, c.Node), true
	}

	// sanitizers
	switch {
	case oneOf(name, "Number", "parseInt", "parseFloat", "Boolean", "Math.floor", "Math.round"):
		return ir.Val{Safe: ir.SanAll}, true
	case oneOf(name, "encodeURIComponent"):
		return clean(a0, ir.SanHTML|ir.SanSSRF|ir.SanRedirect|ir.SanPath)
	case method == "sanitize" && (strings.Contains(strings.ToLower(name), "purify")) ||
		oneOf(name, "sanitize-html", "sanitizeHtml", "escape-html", "escapeHtml", "lodash.escape", "_.escape", "he.encode", "xss", "validator.escape"):
		return clean(a0, ir.SanHTML)
	case oneOf(name, "shell-quote.quote", "shellQuote", "shell-escape"):
		return clean(a0, ir.SanShell)
	case oneOf(name, "path.basename"):
		return clean(a0, ir.SanPath)
	case oneOf(name, "mongo-sanitize", "mongoSanitize", "sanitizeFilter"):
		return clean(a0, ir.SanNoSQL)
	case name == "String":
		return clean(a0, ir.SanNoSQL)
	case (method == "parse" || method == "safeParse") && root != "JSON" && root != "path" && root != "url" && a0.Trust == ir.TrustRemote:
		return clean(a0, ir.SanNoSQL|ir.SanCode)
	case oneOf(name, "JSON.parse", "JSON.stringify", "decodeURIComponent", "decodeURI", "atob", "btoa", "Buffer.from", "URL", "URLSearchParams", "encodeURI", "querystring.parse", "qs.parse", "url.parse"):
		v := a0
		v.Fields = nil
		v.Type = ""
		if oneOf(name, "URL", "URLSearchParams") {
			v.Type = name + "()"
		}
		return v, true
	case oneOf(name, "path.join", "path.resolve", "util.format", "path.normalize") || method == "concat" && c.Recv.Built:
		return joinArgs(c.Args), true
	case name == "Math.random":
		return ir.Val{Type: "Math.random()"}, true
	}

	// code execution
	switch name {
	case "eval", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext":
		e.Report(sinkEval, a0, c.Node)
		return ir.Val{}, true
	case "Function":
		if len(c.Args) > 0 {
			e.Report(sinkFunc, c.Args[len(c.Args)-1], c.Node)
		}
		return ir.Val{}, true
	case "setTimeout", "setInterval":
		if a0.Built && a0.Fn == nil && a0.Trust == ir.TrustRemote {
			e.Report(sinkEval, a0, c.Node)
		}
		return ir.Val{}, true
	}

	// commands
	cp := strings.TrimPrefix(name, "child_process.")
	bare := name == cp && name == method && oneOf(name, "exec", "execSync")
	if cp != name && oneOf(cp, "exec", "execSync") || bare {
		e.Report(sinkCmd, a0, c.Node)
		return ir.Val{}, true
	}
	if cp != name && oneOf(cp, "spawn", "spawnSync", "execFile", "execFileSync", "fork") {
		shell := false
		for _, a := range c.Args {
			if s, ok := a.Fields["shell"]; ok && s.Str != "false" {
				shell = true
			}
		}
		switch {
		case shell:
			e.Report(sinkCmd, joinArgs(c.Args[:min(2, len(c.Args))]), c.Node)
		case oneOf(a0.Str, "sh", "bash", "/bin/sh", "/bin/bash", "cmd", "cmd.exe") && a0.Const && c.Arg(1).Trust > ir.TrustNone:
			e.Report(sinkCmd, c.Arg(1), c.Node)
		case a0.Trust == ir.TrustRemote:
			e.Report(sinkCmd, a0, c.Node)
		}
		return ir.Val{}, true
	}

	// SQL
	if oneOf(method, "query", "execute", "raw", "$queryRawUnsafe", "$executeRawUnsafe", "whereRaw", "orderByRaw", "havingRaw", "literal", "unsafe") && !c.Tagged && len(c.Args) > 0 {
		q := a0
		if t, ok := q.Fields["text"]; ok {
			q = t
		} else if s, ok := q.Fields["sql"]; ok {
			q = s
		}
		if q.Fields == nil && (reSQLText.MatchString(q.Str) || reDBName.MatchString(recv) && method != "literal" && method != "unsafe") {
			e.Report(sinkSQL, q, c.Node)
		}
		return ir.Val{}, true
	}

	// outbound requests
	isHTTP := oneOf(name, "fetch", "axios", "got", "node-fetch", "needle", "ky", "undici.fetch", "undici.request", "http.get", "http.request", "https.get", "https.request") ||
		(oneOf(method, "get", "post", "put", "patch", "delete", "head", "request") && oneOf(root, "axios", "got", "superagent", "needle", "ky", "node-fetch"))
	if isHTTP && len(c.Args) > 0 {
		u := a0
		for _, k := range []string{"url", "hostname", "host"} {
			if f, ok := a0.Fields[k]; ok {
				u = f
				break
			}
		}
		if !ir.FixedHostPrefix(u.Prefix) {
			e.Report(sinkSSRF, u, c.Node)
		}
		return ir.Val{}, true
	}

	// files
	mod := strings.TrimSuffix(name, "."+method)
	if oneOf(mod, "fs", "fs.promises", "fs/promises", "fsp", "fs-extra") && oneOf(strings.TrimSuffix(method, "Sync"),
		"readFile", "writeFile", "appendFile", "createReadStream", "createWriteStream", "unlink", "readdir", "rm", "rmdir", "open", "stat", "access", "mkdir", "copyFile", "rename") {
		e.Report(sinkPath, a0, c.Node)
		return ir.Val{Type: name + "()"}, true
	}

	// responses
	rroot := oneOf(root, "res", "response", "reply")
	if rroot && oneOf(method, "sendFile", "download") {
		if _, rooted := c.Arg(1).Fields["root"]; !rooted {
			e.Report(sinkPath, a0, c.Node)
		}
		return ir.Val{}, true
	}
	if method == "redirect" && (rroot || oneOf(root, "c", "ctx", "Response", "NextResponse")) || name == "redirect" || name == "next/navigation.redirect" {
		dest := a0
		if len(c.Args) == 2 && a0.Const && c.Args[1].Trust > ir.TrustNone {
			dest = c.Args[1] // res.redirect(302, url)
		}
		if !ir.FixedHostPrefix(dest.Prefix) {
			e.Report(sinkRedirect, dest, c.Node)
		}
		return ir.Val{}, true
	}
	if rroot || oneOf(root, "c", "ctx") {
		ct := ""
		switch {
		case oneOf(method, "setHeader", "set", "header") && strings.EqualFold(a0.Str, "content-type"):
			ct = c.Arg(1).Str
		case oneOf(method, "type", "contentType"):
			ct = a0.Str
		}
		if ct != "" && !strings.Contains(strings.ToLower(ct), "html") {
			e.Mark("non-html:" + root)
		}
	}
	if rroot && e.Marked("non-html:"+root) && oneOf(method, "send", "write", "end") {
		return ir.Val{}, true
	}
	if rroot && oneOf(method, "send", "write", "end") && a0.Fields == nil && !strings.Contains(name, ".json") {
		if a0.Trust == ir.TrustRemote && (len(c.Nodes) == 0 || c.Nodes[0].Kind != ir.KArray) {
			e.Report(sinkXSS, a0, c.Node)
		}
		return ir.Val{}, true
	}
	if oneOf(name, "document.write", "document.writeln") || method == "insertAdjacentHTML" {
		reportHTML(e, c.Arg(len(c.Args)-1), c.Node)
		return ir.Val{}, true
	}
	if name == "jsx.dangerouslySetInnerHTML" {
		reportHTML(e, a0, c.Node)
		return ir.Val{}, true
	}

	// NoSQL filters
	if oneOf(method, "findOne", "find", "findOneAndUpdate", "findOneAndDelete", "updateOne", "updateMany", "deleteOne", "deleteMany", "countDocuments") &&
		len(c.Args) > 0 && !strings.Contains(strings.ToLower(recv), "prisma") {
		vals := []ir.Val{a0}
		for _, f := range a0.Fields {
			vals = append(vals, f)
		}
		for _, v := range vals {
			if v.Tainted(ir.SanNoSQL) && v.Trust == ir.TrustRemote && len(v.Trace) > 0 && !v.Built &&
				(strings.Contains(v.Trace[0].Message, ".body") || strings.Contains(v.Trace[0].Message, ".query")) {
				e.Report(sinkNoSQL, v, c.Node)
				break
			}
		}
	}

	// prototype pollution
	if oneOf(mod, "lodash", "_", "lodash-es", "deepmerge") && oneOf(method, "merge", "mergeWith", "defaultsDeep", "set", "setWith") ||
		oneOf(name, "lodash.merge", "lodash.defaultsdeep", "deepmerge") {
		for _, a := range c.Args[min(1, len(c.Args)):] {
			if a.Trust == ir.TrustRemote {
				e.Report(sinkProto, a, c.Node)
				break
			}
		}
		return ir.Val{}, true
	}

	// JWT
	if oneOf(root, "jwt", "jsonwebtoken", "jose") {
		if oneOf(method, "sign", "verify") && c.Arg(1).Const && c.Arg(1).Str != "" && c.Arg(1).Fields == nil && len(c.Args) > 1 {
			e.Config(sinkJWTSecret, c.Node, "literal secret passed to "+name)
		}
		for _, a := range c.Args {
			if alg, ok := a.Fields["algorithms"]; ok && strings.Contains(strings.ToLower(alg.Str), "none") {
				e.Config(sinkJWTNone, c.Node, "algorithms list includes none")
			}
			if alg, ok := a.Fields["algorithm"]; ok && strings.EqualFold(alg.Str, "none") {
				e.Config(sinkJWTNone, c.Node, "algorithm set to none")
			}
		}
	}

	// password hashing
	if name == "crypto.createHash" && oneOf(strings.ToLower(a0.Str), "md5", "sha1") {
		return ir.Val{Type: "weakhash"}, true
	}
	if name == "weakhash.update" && len(c.Nodes) > 0 {
		if strings.Contains(strings.ToLower(nodeName(c.Nodes[0])), "passw") {
			e.Config(sinkWeakHash, c.Node, "password hashed with a fast digest")
		}
		return ir.Val{Type: "weakhash"}, true
	}
	return ir.Val{}, false
}

func nodeName(n *ir.Node) string {
	if n == nil {
		return ""
	}
	if n.Name != "" {
		return n.Name
	}
	for _, k := range n.Kids {
		if s := nodeName(k); s != "" {
			return s
		}
	}
	return ""
}

// reportHTML treats any non-literal, unsanitized markup as worth a look.
func reportHTML(e *ir.Engine, v ir.Val, at *ir.Node) {
	if v.Trust == ir.TrustNone && !v.Const && v.Safe&ir.SanHTML == 0 {
		v.Trust = ir.TrustUnknown
		v.Trace = nil
	}
	v.Built = false
	e.Report(sinkHTML, v, at)
}

func (jsModel) Assign(e *ir.Engine, target *ir.Node, path string, v ir.Val) {
	name := target.Name
	switch {
	case target.Kind == ir.KMember && oneOf(name, "innerHTML", "outerHTML", "dangerouslySetInnerHTML"):
		if h, ok := v.Fields["__html"]; ok {
			v = h
		}
		reportHTML(e, v, target)
	case target.Kind == ir.KMember && (oneOf(path, "location.href", "window.location", "window.location.href", "document.location")):
		if v.Trust == ir.TrustRemote && !ir.FixedHostPrefix(v.Prefix) && len(v.Trace) > 0 && !strings.Contains(v.Trace[0].Message, "location.href") {
			e.Report(sinkRedirect, v, target)
		}
	}
	if strings.HasPrefix(v.Type, "Math.random()") && reTokenName.MatchString(name) {
		e.Config(ir.Sink{RuleID: "js.weak-random", Title: "Math.random used for a secret", Description: "Math.random is predictable.", Severity: finding.SeverityHigh, Category: finding.CatCrypto, CWE: "CWE-338", Remediation: "Use crypto.randomBytes or crypto.randomUUID."}, target, "non-cryptographic generator assigned to "+name)
	}
}
