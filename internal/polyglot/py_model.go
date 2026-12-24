package polyglot

import (
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
	ir "github.com/aditya-c7/scanbase/internal/taintir"
)

var (
	pySQL      = ir.Sink{Class: ir.SanSQL, RuleID: "py.sql-format", Title: "SQL built from dynamic input", Description: "Query text is formatted from data instead of bound parameters.", Severity: finding.SeverityCritical, Category: finding.CatSQLi, CWE: "CWE-89", Remediation: "Pass parameters as the second argument of execute.", Role: "query-text"}
	pyShell    = ir.Sink{Class: ir.SanShell, RuleID: "py.shell-true", Title: "subprocess with shell=True", Description: "The shell interprets metacharacters in this command.", Severity: finding.SeverityCritical, Category: finding.CatCMDi, CWE: "CWE-78", Remediation: "Pass argv as a list and leave shell=False.", Role: "shell-string"}
	pyArgv     = ir.Sink{Class: ir.SanShell, RuleID: "py.cmdi", Title: "request data chooses the program to run", Description: "The executable or command is controlled by input.", Severity: finding.SeverityCritical, Category: finding.CatCMDi, CWE: "CWE-78", Remediation: "Fix the program name and pass data as arguments.", Role: "argv"}
	pyEval     = ir.Sink{Class: ir.SanCode, RuleID: "py.eval", Title: "eval() executes dynamic code", Description: "eval on untrusted strings is code execution.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Use ast.literal_eval or a real parser.", Role: "code"}
	pyExec     = ir.Sink{Class: ir.SanCode, RuleID: "py.exec", Title: "exec() executes dynamic code", Description: "exec on untrusted strings is code execution.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-95", Remediation: "Do not exec user-controlled strings.", Role: "code"}
	pyPickle   = ir.Sink{Class: ir.SanDeser, RuleID: "py.pickle", Title: "pickle deserialization", Description: "Unpickling untrusted data executes arbitrary code.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-502", Remediation: "Use JSON for untrusted data.", Role: "data"}
	pyYAML     = ir.Sink{Class: ir.SanDeser, RuleID: "py.yaml-load", Title: "yaml.load without SafeLoader", Description: "PyYAML load can construct arbitrary objects.", Severity: finding.SeverityHigh, Category: finding.CatPolyglot, CWE: "CWE-502", Remediation: "Use yaml.safe_load.", Role: "data"}
	pySSRF     = ir.Sink{Class: ir.SanSSRF, RuleID: "py.ssrf", Title: "SSRF via tainted URL", Description: "Request data controls where the server connects.", Severity: finding.SeverityHigh, Category: finding.CatSSRF, CWE: "CWE-918", Remediation: "Allow-list the scheme and hostname.", Role: "url"}
	pyPath     = ir.Sink{Class: ir.SanPath, RuleID: "py.path", Title: "path traversal", Description: "Request data selects a file path.", Severity: finding.SeverityHigh, Category: finding.CatPath, CWE: "CWE-22", Remediation: "Use secure_filename or check the resolved path stays in the base directory.", Role: "path"}
	pySSTI     = ir.Sink{Class: ir.SanSSTI, RuleID: "py.ssti", Title: "server-side template injection", Description: "Request data is compiled as a template.", Severity: finding.SeverityCritical, Category: finding.CatPolyglot, CWE: "CWE-1336", Remediation: "Pass data as template variables.", Role: "code"}
	pyXSS      = ir.Sink{Class: ir.SanHTML, RuleID: "py.xss", Title: "unescaped HTML from request data", Description: "Request data is marked safe or returned as HTML.", Severity: finding.SeverityHigh, Category: finding.CatXSS, CWE: "CWE-79", Remediation: "Escape with markupsafe.escape.", Role: "response"}
	pyRedirect = ir.Sink{Class: ir.SanRedirect, RuleID: "py.redirect", Title: "open redirect", Description: "Request data chooses the redirect destination.", Severity: finding.SeverityMedium, Category: finding.CatRedirect, CWE: "CWE-601", Remediation: "Allow only same-origin relative paths.", Role: "url"}
	pyTLS      = ir.Sink{RuleID: "py.tls-verify", Title: "TLS certificate verification disabled", Description: "verify=False allows interception.", Severity: finding.SeverityHigh, Category: finding.CatCrypto, CWE: "CWE-295", Remediation: "Remove verify=False."}
	pyJWTNone  = ir.Sink{RuleID: "py.jwt-unverified", Title: "JWT accepted without verification", Description: "Unsigned or forged tokens are accepted.", Severity: finding.SeverityCritical, Category: finding.CatJWT, CWE: "CWE-347", Remediation: "Verify the signature with a pinned algorithm."}
	pyJWTKey   = ir.Sink{RuleID: "py.jwt-hardcoded-secret", Title: "hardcoded JWT secret", Description: "A literal signing secret lets anyone with the source forge tokens.", Severity: finding.SeverityHigh, Category: finding.CatJWT, CWE: "CWE-321", Remediation: "Load the secret from a secret store."}
	pyHash     = ir.Sink{RuleID: "py.weak-password-hash", Title: "fast hash used for a password", Description: "MD5 and SHA-1 are trivially brute forced.", Severity: finding.SeverityHigh, Category: finding.CatCrypto, CWE: "CWE-916", Remediation: "Use bcrypt, scrypt or argon2."}
)

type pyModel struct{}

var pyRemote = []string{"args", "form", "values", "json", "data", "headers", "cookies", "files", "query_string", "GET", "POST", "body", "query_params", "path_params", "stream", "META", "full_path", "url"}

var pyGlobals = map[string]bool{"os": true, "sys": true, "re": true, "json": true, "len": true, "str": true, "int": true, "float": true, "bool": true, "list": true, "dict": true, "set": true, "tuple": true, "open": true, "range": true, "print": true, "eval": true, "exec": true, "compile": true, "getattr": true, "format": true, "repr": true, "sorted": true, "max": true, "min": true, "isinstance": true, "enumerate": true, "zip": true, "map": true, "filter": true, "bytes": true, "type": true, "super": true, "__name__": true, "__file__": true, "True": true, "False": true, "None": true, "input": true}

func (pyModel) Source(path string) (ir.Trust, string, bool) {
	p := strings.TrimPrefix(strings.TrimPrefix(path, "flask."), "fastapi.")
	p = strings.TrimPrefix(p, "self.")
	if rest, ok := strings.CutPrefix(p, "request."); ok {
		first, _, _ := strings.Cut(rest, ".")
		if oneOf(first, pyRemote...) {
			return ir.TrustRemote, "untrusted request." + first, true
		}
	}
	if p == "os.environ" || strings.HasPrefix(p, "os.environ.") || p == "sys.argv" {
		return ir.TrustOperator, "operator input " + p, true
	}
	if pyGlobals[path] {
		return ir.TrustNone, "", true
	}
	return ir.TrustNone, "", false
}

var sqlMethods = []string{"execute", "executemany", "executescript", "raw", "exec_driver_sql"}

func (pyModel) Call(e *ir.Engine, c *ir.Call) (ir.Val, bool) {
	name, method, a0 := c.Name, c.Method, c.Arg(0)
	name = strings.TrimPrefix(name, "builtins.")
	if kw, ok := c.Kw["verify"]; ok && kw.Str == "False" {
		e.Config(pyTLS, c.Node, "verify=False")
	}
	root, _, _ := strings.Cut(name, ".")

	switch {
	case oneOf(name, "int", "float", "bool", "len", "uuid.UUID"):
		return ir.Val{Safe: ir.SanAll}, true
	case oneOf(name, "shlex.quote", "pipes.quote"):
		return clean(a0, ir.SanShell)
	case oneOf(name, "html.escape", "markupsafe.escape", "flask.escape", "bleach.clean", "django.utils.html.escape", "cgi.escape"):
		return clean(a0, ir.SanHTML)
	case oneOf(name, "werkzeug.utils.secure_filename", "secure_filename", "os.path.basename"):
		return clean(a0, ir.SanPath)
	case oneOf(name, "urllib.parse.quote", "urllib.parse.quote_plus"):
		return clean(a0, ir.SanHTML|ir.SanRedirect|ir.SanSSRF)
	case name == "os.path.join" || name == "os.path.abspath" || name == "os.path.normpath" || name == "os.path.realpath" || name == "pathlib.Path" || name == "urllib.parse.urljoin" || method == "format" && c.Node.Kids[0].Kind == ir.KMember:
		args := c.Args
		if method == "format" && c.Node.Kids[0].Kind == ir.KMember {
			args = append([]ir.Val{c.Recv}, args...)
			for _, v := range c.Kw {
				args = append(args, v)
			}
		}
		return joinArgs(args), true
	case method == "join" && len(c.Args) == 1:
		v := ir.Join(c.Recv, a0)
		v.Built = true
		return v, true
	case oneOf(name, "os.getenv"):
		return e.Source(ir.TrustOperator, "operator input os.getenv", c.Node), true
	case name == "input":
		return e.Source(ir.TrustOperator, "operator input", c.Node), true
	case name == "open" || name == "io.open":
		e.Report(pyPath, a0, c.Node)
		if a0.Trust == ir.TrustRemote {
			return a0, true
		}
		return e.Source(ir.TrustOperator, "local file content", c.Node), true
	case name == "request.get_json" || name == "flask.request.get_json" || name == "flask.request.get_data" || name == "request.get_data":
		return e.Source(ir.TrustRemote, "untrusted request body", c.Node), true
	case name == "eval":
		e.Report(pyEval, a0, c.Node)
		return ir.Val{}, true
	case name == "exec":
		if a0.Type != "compile()" {
			e.Report(pyExec, a0, c.Node)
		} else {
			e.Report(pyExec, ir.Val{Trust: a0.Trust, Trace: a0.Trace}, c.Node)
		}
		return ir.Val{}, true
	case name == "compile":
		v := a0
		v.Type, v.Fields = "compile()", nil
		return v, true
	case oneOf(name, "pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "dill.loads", "dill.load", "jsonpickle.decode", "marshal.loads", "pandas.read_pickle", "shelve.open"):
		e.Report(pyPickle, a0, c.Node)
		return ir.Val{}, true
	case oneOf(name, "yaml.load", "yaml.unsafe_load", "yaml.full_load", "yaml.load_all"):
		loader := c.Kw["Loader"]
		if len(c.Args) > 1 {
			loader = c.Args[1]
		}
		if name == "yaml.unsafe_load" || !strings.Contains(loader.Type, "SafeLoader") {
			if a0.Trust == ir.TrustRemote {
				e.Report(pyYAML, a0, c.Node)
			} else if name != "yaml.full_load" {
				e.Config(pyYAML, c.Node, "loader can construct arbitrary objects")
			}
		}
		return ir.Val{}, true
	case oneOf(name, "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell", "commands.getoutput"):
		e.Report(pyShell, a0, c.Node)
		return ir.Val{}, true
	case root == "subprocess" && oneOf(method, "run", "call", "check_call", "check_output", "Popen"):
		cmd := a0
		if v, ok := c.Kw["args"]; ok {
			cmd = v
		}
		if c.Kw["shell"].Str == "True" {
			e.Report(pyShell, cmd, c.Node)
		} else if cmd.Trust == ir.TrustRemote && len(c.Nodes) > 0 {
			// without a shell only the program name is dangerous
			n := c.Nodes[0]
			if n.Kind != ir.KArray || len(n.Kids) > 0 && n.Kids[0].Kind != ir.KString {
				e.Report(pyArgv, cmd, c.Node)
			}
		}
		return ir.Val{}, true
	case oneOf(name, "flask.render_template_string", "render_template_string", "jinja2.Template", "django.template.Template", "mako.template.Template"):
		e.Report(pySSTI, onlyRemote(a0), c.Node)
		return ir.Val{}, true
	case oneOf(name, "flask.redirect", "redirect", "django.shortcuts.redirect", "django.http.HttpResponseRedirect", "HttpResponseRedirect", "RedirectResponse", "fastapi.responses.RedirectResponse", "starlette.responses.RedirectResponse"):
		if v, ok := c.Kw["url"]; ok {
			a0 = v
		}
		if !ir.FixedHostPrefix(a0.Prefix) {
			e.Report(pyRedirect, onlyRemote(a0), c.Node)
		}
		return ir.Val{}, true
	case oneOf(name, "markupsafe.Markup", "flask.Markup", "django.utils.safestring.mark_safe", "django.http.HttpResponse", "fastapi.responses.HTMLResponse", "flask.make_response"):
		e.Report(pyXSS, onlyRemote(a0), c.Node)
		return ir.Val{}, true
	case oneOf(name, "flask.send_file", "send_file", "os.remove", "os.unlink", "shutil.rmtree", "FileResponse", "fastapi.responses.FileResponse"):
		e.Report(pyPath, a0, c.Node)
		return ir.Val{}, true
	}

	// outbound requests, including client instances
	if oneOf(root, "requests", "httpx", "aiohttp", "urllib3") && oneOf(method, "get", "post", "put", "patch", "delete", "head", "request", "urlopen", "stream") ||
		oneOf(name, "urllib.request.urlopen", "urllib.request.Request", "urllib.request.urlretrieve", "urlopen") {
		u := a0
		if method == "request" || method == "stream" {
			u = c.Arg(1)
		}
		if v, ok := c.Kw["url"]; ok {
			u = v
		}
		if !ir.FixedHostPrefix(u.Prefix) {
			e.Report(pySSRF, u, c.Node)
		}
		return ir.Val{}, true
	}

	// SQL
	isSQL := oneOf(method, sqlMethods...) && len(c.Args) > 0
	if oneOf(name, "sqlalchemy.text", "text", "sqlalchemy.sql.text", "django.db.models.expressions.RawSQL") || method == "extra" {
		isSQL = len(c.Args) > 0 && (name != "text" || reSQLText.MatchString(a0.Str))
	}
	if isSQL {
		if a0.Fields == nil && (a0.Built || a0.Trust == ir.TrustRemote) {
			e.Report(pySQL, a0, c.Node)
		}
		return ir.Val{}, true
	}

	if oneOf(name, "jwt.decode", "jose.jwt.decode") {
		algs := c.Kw["algorithms"]
		if c.Kw["verify"].Str == "False" || strings.Contains(strings.ToLower(algs.Str), "none") || strings.Contains(c.Kw["options"].Str, "False") {
			e.Config(pyJWTNone, c.Node, "signature verification disabled")
		}
	}
	if oneOf(name, "jwt.encode", "jose.jwt.encode") && len(c.Args) > 1 && c.Args[1].Const && c.Args[1].Str != "" {
		e.Config(pyJWTKey, c.Node, "literal secret passed to "+name)
	}
	if oneOf(name, "hashlib.md5", "hashlib.sha1") && len(c.Nodes) > 0 && strings.Contains(strings.ToLower(nodeName(c.Nodes[0])), "passw") {
		e.Config(pyHash, c.Node, "password hashed with a fast digest")
	}
	return ir.Val{}, false
}

// onlyRemote drops weaker evidence for sinks that are normal with local data.
func onlyRemote(v ir.Val) ir.Val {
	if v.Trust != ir.TrustRemote {
		return ir.Val{Const: true, Safe: ir.SanAll}
	}
	return v
}

func (pyModel) Assign(*ir.Engine, *ir.Node, string, ir.Val) {}
