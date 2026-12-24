package iac

import (
	"path"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

var datastorePorts = map[int]string{5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 1433: "SQL Server", 2379: "etcd"}

var defaultPasswords = map[string]bool{"password": true, "admin": true, "root": true, "123456": true, "changeme": true, "postgres": true, "secret": true, "example": true}

var dangerousCaps = map[string]bool{"ALL": true, "SYS_ADMIN": true, "SYS_PTRACE": true, "NET_ADMIN": true, "SYS_MODULE": true}

type port struct {
	published, target int
	host              string
	line              int
}

func (p port) allInterfaces() bool {
	return p.host == "" || p.host == "0.0.0.0" || p.host == "::" || p.host == "[::]"
}

// interpolate applies compose "${VAR:-default}" defaults.
func interpolate(s string) string {
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			return s
		}
		j := strings.Index(s[i:], "}")
		if j < 0 {
			return s
		}
		expr := s[i+2 : i+j]
		def := ""
		if k := strings.Index(expr, "-"); k >= 0 {
			def = expr[k+1:]
		}
		s = s[:i] + def + s[i+j+1:]
	}
}

func atoi(s string) int {
	s, _, _ = strings.Cut(s, "-")
	s, _, _ = strings.Cut(s, "/")
	n, _ := strconv.Atoi(s)
	return n
}

func parsePorts(n *yaml.Node) []port {
	var out []port
	for _, it := range cfgparse.Items(n) {
		if it.Kind == yaml.MappingNode {
			p := port{line: it.Line, host: cfgparse.Str(cfgparse.Get(it, "host_ip")), published: atoi(cfgparse.Str(cfgparse.Get(it, "published"))), target: atoi(cfgparse.Str(cfgparse.Get(it, "target")))}
			if cfgparse.Str(cfgparse.Get(it, "published")) != "" {
				out = append(out, p)
			}
			continue
		}
		s := interpolate(cfgparse.Str(it))
		p := port{line: it.Line}
		if strings.HasPrefix(s, "[") {
			if i := strings.Index(s, "]:"); i > 0 {
				p.host, s = s[1:i], s[i+2:]
			}
		}
		parts := strings.Split(s, ":")
		p.target = atoi(parts[len(parts)-1])
		switch len(parts) {
		case 1: // random host port, still published on all interfaces
			p.published = 0
		case 2:
			p.published = atoi(parts[0])
		default:
			p.published = atoi(parts[len(parts)-2])
			p.host = strings.Join(parts[:len(parts)-2], ":")
		}
		out = append(out, p)
	}
	return out
}

type envVar struct {
	val  string
	line int
}

func environment(n *yaml.Node) (map[string]envVar, []string) {
	out := map[string]envVar{}
	var keys []string
	for _, kv := range cfgparse.Pairs(n) {
		out[kv.Key] = envVar{cfgparse.Str(kv.Val), kv.Line}
		keys = append(keys, kv.Key)
	}
	for _, it := range cfgparse.Items(n) {
		k, v, _ := strings.Cut(cfgparse.Str(it), "=")
		out[k] = envVar{v, it.Line}
		keys = append(keys, k)
	}
	return out, keys
}

func composeFile(f cfgparse.File, doc *yaml.Node, res *Result) {
	const high, med = finding.ConfidenceHigh, finding.ConfidenceMedium
	for _, svc := range cfgparse.Pairs(cfgparse.Get(doc, "services")) {
		v := svc.Val
		info := Service{File: f.Path, Rel: f.Rel, Name: svc.Key, Line: svc.Line}
		add := func(line int, rule string, sev finding.Severity, conf finding.Confidence, cat finding.Category, cwe, title, desc, fix string) {
			fd := f.Issue(line, rule, sev, conf, cat, cwe, title, desc, fix)
			fd.EnclosingSymbol = svc.Key
			fd.Evidence = append(fd.Evidence, "service: "+svc.Key)
			res.Findings = append(res.Findings, fd)
		}
		cat := finding.CatCompose

		image := strings.ToLower(interpolate(cfgparse.Str(cfgparse.Get(v, "image"))))
		base := image[strings.LastIndex(image, "/")+1:]
		base, _, _ = strings.Cut(base, "@")
		base, _, _ = strings.Cut(base, ":")

		if b, ok := cfgparse.Lookup(v, "build"); ok {
			ctx, df := cfgparse.Str(b.Val), "Dockerfile"
			if ctx == "" {
				ctx = cfgparse.Str(cfgparse.Get(b.Val, "context"))
				if d := cfgparse.Str(cfgparse.Get(b.Val, "dockerfile")); d != "" {
					df = d
				}
			}
			if !strings.Contains(ctx, "://") {
				info.Dockerfile = path.Join(path.Dir(f.Rel), ctx, df)
			}
		}

		ports := parsePorts(cfgparse.Get(v, "ports"))
		hostNet := cfgparse.Str(cfgparse.Get(v, "network_mode")) == "host"
		for _, p := range ports {
			if p.allInterfaces() {
				info.Public = true
			}
		}

		if cfgparse.True(cfgparse.Get(v, "privileged")) {
			p, _ := cfgparse.Lookup(v, "privileged")
			add(p.Line, "compose.privileged", finding.SeverityCritical, high, cat, "CWE-250", "Privileged container: "+svc.Key, "privileged: true removes isolation from the host.", "Remove privileged and add only the capabilities needed.")
		}
		for _, it := range cfgparse.Items(cfgparse.Get(v, "volumes")) {
			src, target, ro := "", "", false
			if it.Kind == yaml.MappingNode {
				src, target = cfgparse.Str(cfgparse.Get(it, "source")), cfgparse.Str(cfgparse.Get(it, "target"))
				ro = cfgparse.True(cfgparse.Get(it, "read_only"))
			} else {
				parts := strings.Split(interpolate(cfgparse.Str(it)), ":")
				if len(parts) < 2 {
					continue
				}
				src, target = parts[0], parts[1]
				ro = len(parts) > 2 && strings.Contains(parts[2], "ro")
			}
			switch {
			case strings.HasSuffix(src, "docker.sock") || strings.HasSuffix(target, "docker.sock"):
				sev := finding.SeverityCritical
				if ro {
					sev = finding.SeverityHigh
				}
				add(it.Line, "compose.docker-sock", sev, high, cat, "CWE-250", "Docker socket mounted into "+svc.Key, "Access to the Docker socket is root on the host.", "Remove the mount or use a restricted socket proxy.")
			case src == "/" || src == "/etc" || src == "/root" || src == "/home" || src == "/proc" || src == "/sys" || src == "/var/lib/docker":
				add(it.Line, "compose.sensitive-host-mount", finding.SeverityHigh, high, cat, "CWE-732", "Sensitive host path mounted: "+src, "The container can read or change host files.", "Mount only what is required, read-only.")
			}
		}
		for _, k := range []string{"network_mode", "pid", "ipc"} {
			if p, ok := cfgparse.Lookup(v, k); ok && cfgparse.Str(p.Val) == "host" {
				sev := finding.SeverityHigh
				if k == "ipc" {
					sev = finding.SeverityMedium
				}
				add(p.Line, "compose.host-namespace", sev, high, cat, "CWE-668", svc.Key+" shares the host "+strings.TrimSuffix(k, "_mode")+" namespace", k+": host removes isolation.", "Use bridge networking and private namespaces.")
			}
		}
		for _, it := range cfgparse.Items(cfgparse.Get(v, "cap_add")) {
			if c := strings.TrimPrefix(strings.ToUpper(cfgparse.Str(it)), "CAP_"); dangerousCaps[c] {
				add(it.Line, "compose.dangerous-cap", finding.SeverityHigh, high, cat, "CWE-250", "Dangerous capability "+c, "The capability allows container escape or host network control.", "Drop it.")
			}
		}

		env, keys := environment(cfgparse.Get(v, "environment"))
		command := cfgparse.Str(cfgparse.Get(v, "command")) + " " + cfgparse.Str(cfgparse.Get(v, "entrypoint"))
		for _, it := range cfgparse.Items(cfgparse.Get(v, "command")) {
			command += " " + cfgparse.Str(it)
		}
		kind := ""
		switch {
		case strings.Contains(base, "postgres") || base == "postgis" || base == "timescaledb":
			kind = "PostgreSQL"
		case strings.HasPrefix(base, "mysql") || strings.HasPrefix(base, "mariadb"):
			kind = "MySQL"
		case base == "redis" || base == "valkey" || base == "redis-stack":
			kind = "Redis"
		case base == "mongo" || base == "mongodb-community-server":
			kind = "MongoDB"
		case strings.HasPrefix(base, "elasticsearch"):
			kind = "Elasticsearch"
		}
		info.Datastore = kind != ""
		exposedPort := 0
		for _, p := range ports {
			name := datastorePorts[p.target]
			if name == "" {
				name = datastorePorts[p.published]
			}
			if name != "" && p.allInterfaces() {
				exposedPort = p.target
				add(p.line, "compose.db-exposed", finding.SeverityHigh, high, cat, "CWE-668", name+" port published on all interfaces", "Anyone who can reach the host can reach the datastore.", "Bind to 127.0.0.1 or keep it on the internal network.")
			}
		}
		// Host networking publishes a datastore's port without a ports entry.
		if hostNet && info.Datastore {
			info.Public = true
			exposedPort = 1
		}

		noAuth, noAuthLine := "", svc.Line
		has := func(k string) bool { e, ok := env[k]; return ok && e.val != "" }
		switch kind {
		case "PostgreSQL":
			if e := env["POSTGRES_HOST_AUTH_METHOD"]; e.val == "trust" {
				noAuth, noAuthLine = "POSTGRES_HOST_AUTH_METHOD=trust", e.line
			}
		case "MySQL":
			for _, k := range []string{"MYSQL_ALLOW_EMPTY_PASSWORD", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "MARIADB_ALLOW_EMPTY_PASSWORD"} {
				if e, ok := env[k]; ok && e.val != "" && e.val != "0" && !strings.EqualFold(e.val, "no") && !strings.EqualFold(e.val, "false") {
					noAuth, noAuthLine = k+" is set", e.line
				}
			}
		case "Redis":
			if !strings.Contains(command, "requirepass") && !strings.Contains(command, ".conf") && !has("REDIS_PASSWORD") && !has("VALKEY_PASSWORD") && !has("REDIS_ARGS") {
				noAuth = "no requirepass"
			}
		case "MongoDB":
			if !has("MONGO_INITDB_ROOT_PASSWORD") && !has("MONGO_INITDB_ROOT_PASSWORD_FILE") && !strings.Contains(command, "--auth") {
				noAuth = "no root credentials"
			}
		case "Elasticsearch":
			if e := env["xpack.security.enabled"]; strings.EqualFold(e.val, "false") {
				noAuth, noAuthLine = "xpack.security.enabled=false", e.line
			}
		}
		if noAuth != "" {
			sev := finding.SeverityMedium
			if exposedPort != 0 {
				sev = finding.SeverityHigh
			}
			add(noAuthLine, "compose.db-no-auth", sev, med, cat, "CWE-306", kind+" runs without authentication", noAuth, "Enable authentication with a strong secret.")
		}

		for _, k := range keys {
			e := env[k]
			if !reSecretName.MatchString(k) || reNotSecret.MatchString(k) {
				continue
			}
			val := e.val
			isDefault := defaultPasswords[strings.ToLower(interpolate(val))]
			switch {
			case isDefault:
				add(e.line, "compose.default-creds", finding.SeverityMedium, med, cat, "CWE-1392", "Default credential in "+k, "A guessable password is configured.", "Use a strong secret from a secret store.")
			case !placeholder(val):
				add(e.line, "compose.secret-env", finding.SeverityMedium, med, finding.CatSecret, "CWE-798", "Plaintext secret in environment: "+k, "The value is committed with the compose file.", "Use Docker secrets or an untracked env file.")
			}
		}
		res.Services = append(res.Services, info)
	}
}
