package surface

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Entry is one discovered attack-surface item.
type Entry struct {
	Kind   string `json:"kind"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Detail string `json:"detail"`
	Auth   string `json:"auth"` // authenticated, unauthenticated, unknown
	Public bool   `json:"public"`
}

// Report is the attack surface of a scan.
type Report struct {
	Entries    []Entry  `json:"entries"`
	Unauth     []Entry  `json:"unauthenticated"`
	Binds      []Entry  `json:"binds"`
	Uploads    []Entry  `json:"uploads"`
	Webhooks   []Entry  `json:"webhooks"`
	Datastores []Entry  `json:"datastores"`
	Secrets    []string `json:"sensitive_env"`
}

type file struct {
	Rel   string
	Lines []string
}

var (
	reRoute     = regexp.MustCompile(`(?i)\b(?:app|router|r|e|api)\.(get|post|put|patch|delete|use|all)\s*\(\s*['"]([^'"]+)['"]`)
	reGoHandle  = regexp.MustCompile(`\b(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\s*\(\s*["']([^"']+)["']`)
	rePyRoute   = regexp.MustCompile(`@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]`)
	reNext      = regexp.MustCompile(`export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b`)
	reBindAll   = regexp.MustCompile(`0\.0\.0\.0`)
	reListen    = regexp.MustCompile(`ListenAndServe\s*\(`)
	reListenTLS = regexp.MustCompile(`ListenAndServeTLS\s*\(`)
	reAuth      = regexp.MustCompile(`(?i)\b(auth|authenticate|requireAuth|jwt|session|passport|middleware)\b`)
	reUpload    = regexp.MustCompile(`(?i)\b(multer|multipart|UploadFile|formFile|SaveUploadedFile)\b`)
	reWebhook   = regexp.MustCompile(`(?i)webhook`)
	reDB        = regexp.MustCompile(`(?i)\b(sql\.Open|mongoose\.connect|createPool|psycopg|sqlite3\.connect|MongoClient)\b`)
	reEnv       = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\b`)
	reCLI       = regexp.MustCompile(`\b(flag\.|os\.Args|argparse|process\.argv|cobra\.)`)
)

// Map discovers entry points and trust-boundary signals.
func Map(files []file) Report {
	return MapFiles(convert(files))
}

// Input is a scanned file.
type Input struct {
	Rel   string
	Lines []string
}

func convert(files []file) []Input {
	out := make([]Input, len(files))
	for i, f := range files {
		out[i] = Input{Rel: f.Rel, Lines: f.Lines}
	}
	return out
}

// MapFiles discovers entry points.
func MapFiles(files []Input) Report {
	var rep Report
	for _, f := range files {
		rel := filepath.ToSlash(f.Rel)
		fileAuth := "unknown"
		joined := strings.Join(f.Lines, "\n")
		if reAuth.MatchString(joined) {
			fileAuth = "authenticated"
		}
		nextRoute := strings.Contains(rel, "/api/") || strings.HasPrefix(rel, "api/") || strings.Contains(rel, "app/api/")
		for i, line := range f.Lines {
			n := i + 1
			add := func(kind, detail, auth string, public bool) {
				e := Entry{Kind: kind, File: rel, Line: n, Detail: detail, Auth: auth, Public: public}
				rep.Entries = append(rep.Entries, e)
				if auth == "unauthenticated" {
					rep.Unauth = append(rep.Unauth, e)
				}
			}
			if m := reRoute.FindStringSubmatch(line); len(m) == 3 {
				auth := routeAuth(line, fileAuth)
				add("http", strings.ToUpper(m[1])+" "+m[2], auth, auth != "authenticated")
			}
			if m := reGoHandle.FindStringSubmatch(line); len(m) == 2 {
				auth := routeAuth(line, fileAuth)
				add("http", m[1], auth, auth != "authenticated")
			}
			if m := rePyRoute.FindStringSubmatch(line); len(m) == 2 {
				auth := routeAuth(line, fileAuth)
				add("http", m[1], auth, auth != "authenticated")
			}
			if nextRoute && reNext.MatchString(line) {
				add("http", "Next.js "+strings.TrimSpace(line), "unauthenticated", true)
			}
			if reBindAll.MatchString(line) {
				e := Entry{Kind: "bind", File: rel, Line: n, Detail: "binds 0.0.0.0", Auth: "unknown", Public: true}
				rep.Entries = append(rep.Entries, e)
				rep.Binds = append(rep.Binds, e)
			}
			if reListen.MatchString(line) && !reListenTLS.MatchString(line) {
				e := Entry{Kind: "listen", File: rel, Line: n, Detail: "ListenAndServe without TLS", Public: true}
				rep.Entries = append(rep.Entries, e)
				rep.Binds = append(rep.Binds, e)
			}
			if reUpload.MatchString(line) {
				e := Entry{Kind: "upload", File: rel, Line: n, Detail: strings.TrimSpace(line)}
				rep.Uploads = append(rep.Uploads, e)
				rep.Entries = append(rep.Entries, e)
			}
			if reWebhook.MatchString(line) && (strings.Contains(line, "http") || strings.Contains(line, "route") || strings.Contains(line, "post") || strings.Contains(line, "/")) {
				auth := routeAuth(line, fileAuth)
				e := Entry{Kind: "webhook", File: rel, Line: n, Detail: strings.TrimSpace(line), Auth: auth, Public: auth != "authenticated"}
				rep.Webhooks = append(rep.Webhooks, e)
				rep.Entries = append(rep.Entries, e)
				if auth == "unauthenticated" {
					rep.Unauth = append(rep.Unauth, e)
				}
			}
			if reDB.MatchString(line) {
				e := Entry{Kind: "datastore", File: rel, Line: n, Detail: strings.TrimSpace(line)}
				rep.Datastores = append(rep.Datastores, e)
			}
			if reCLI.MatchString(line) {
				rep.Entries = append(rep.Entries, Entry{Kind: "cli", File: rel, Line: n, Detail: "CLI or process argument entry"})
			}
			if m := reEnv.FindStringSubmatch(line); len(m) == 2 {
				rep.Secrets = append(rep.Secrets, m[1])
			}
		}
	}
	rep.Secrets = uniq(rep.Secrets)
	return rep
}

func routeAuth(line, fileAuth string) string {
	if reAuth.MatchString(line) {
		return "authenticated"
	}
	if fileAuth == "authenticated" && strings.Contains(strings.ToLower(line), "use(") {
		return "authenticated"
	}
	// A route registration with no auth token on the line is treated as unauthenticated
	// unless the file clearly wires auth middleware onto that same line.
	return "unauthenticated"
}

// Hotspot reports whether a finding sits on an unauthenticated entry file.
func Hotspot(rep Report, file string, line int) bool {
	file = filepath.ToSlash(file)
	for _, e := range rep.Unauth {
		if e.File == file && (line == 0 || abs(e.Line-line) <= 30 || e.Line <= line) {
			return true
		}
	}
	for _, e := range rep.Binds {
		if e.File == file {
			return true
		}
	}
	return false
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
