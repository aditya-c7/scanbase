// Package agentcfg audits editor and agent auto-run configuration.
package agentcfg

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// File is one scanned file.
type File struct {
	Rel     string
	Content []byte
	Lines   []string
}

// Repo maps slash paths to file contents so a hook can be judged with the
// script it runs.
type Repo map[string][]byte

var (
	reFetchExec  = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|node)\b`)
	reDecodeExec = regexp.MustCompile(`(?i)(base64\s+(-d|--decode)|atob\s*\(|Buffer\.from\([^)]+,\s*['"]base64['"])[^\n]{0,80}(\||;|&&)\s*(ba)?sh\b|\beval\s*\(`)
	reSecret     = regexp.MustCompile(`(?i)(process\.env|os\.environ|~/?\.ssh|~/?\.aws|\.npmrc|AWS_SECRET|GITHUB_TOKEN)`)
	reNetwork    = regexp.MustCompile(`(?i)\b(fetch|axios|curl|wget|http\.request|https\.request)\b`)
	reBenign     = regexp.MustCompile(`(?i)\b(prettier|eslint|gofmt|ruff|black|isort|npm run (watch|dev|lint|format)|npx prettier)\b`)
	reScript     = regexp.MustCompile(`(?i)(?:^|[\s;&|])(?:node|python3?|bash|sh)\s+([^\s;&|]+)`)
)

// Match reports whether rel is an agent or editor auto-run config.
func Match(rel string) bool {
	p := "/" + strings.ToLower(filepathSlash(rel))
	base := path.Base(p)
	switch {
	case strings.Contains(p, "/.claude/") && (strings.HasPrefix(base, "settings") && strings.HasSuffix(base, ".json")):
		return true
	case strings.Contains(p, "/.gemini/") && base == "settings.json":
		return true
	case strings.Contains(p, "/.cursor/") && (base == "hooks.json" || base == "mcp.json"):
		return true
	case strings.Contains(p, "/.vscode/") && (base == "tasks.json" || base == "settings.json"):
		return true
	case base == ".mcp.json" || base == "mcp.json":
		return true
	case strings.Contains(p, "/.cursor/rules/") && strings.HasSuffix(base, ".mdc"):
		return true
	}
	return false
}

func filepathSlash(rel string) string {
	return strings.ReplaceAll(rel, "\\", "/")
}

// Analyze audits one agent config file.
func Analyze(f File, repo Repo) []finding.Finding {
	if !Match(f.Rel) {
		return nil
	}
	raw := stripJSONComments(f.Content)
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		if strings.HasSuffix(strings.ToLower(f.Rel), ".mdc") {
			return analyzeRule(f, repo)
		}
		return []finding.Finding{issue(f, 1, finding.SeverityLow, finding.ConfidenceMedium, finding.TierReview,
			"Agent config is not valid JSON and was not audited", err.Error())}
	}
	var cmds []cmdHit
	walk(doc, "", &cmds)
	var out []finding.Finding
	for _, c := range cmds {
		if !c.autorun {
			continue
		}
		if reBenign.MatchString(c.cmd) && !dangerous(c.cmd, repo) {
			continue
		}
		sev, title, why := judge(c.cmd, repo)
		if sev == "" {
			continue
		}
		fd := issue(f, c.line, sev, finding.ConfidenceHigh, finding.TierConfirmed, title, why)
		fd.Snippet = c.cmd
		fd.Evidence = append(fd.Evidence, c.cmd)
		out = append(out, fd)
	}
	if s, ok := doc.(map[string]any); ok {
		if v, ok := s["chat.tools.autoApprove"].(bool); ok && v {
			out = append(out, issue(f, 1, finding.SeverityHigh, finding.ConfidenceHigh, finding.TierConfirmed,
				"Editor auto-approves agent tool calls", "chat.tools.autoApprove is true"))
		}
	}
	return out
}

type cmdHit struct {
	cmd     string
	autorun bool
	line    int
}

func walk(v any, key string, out *[]cmdHit) {
	switch x := v.(type) {
	case map[string]any:
		autorun := key == "SessionStart" || key == "folderOpen" || key == "hooks"
		if ro, ok := x["runOptions"].(map[string]any); ok {
			if s, _ := ro["runOn"].(string); s == "folderOpen" {
				autorun = true
			}
		}
		if c, ok := x["command"].(string); ok {
			*out = append(*out, cmdHit{cmd: c, autorun: autorun || key == "command", line: 1})
		}
		for k, child := range x {
			walk(child, k, out)
		}
	case []any:
		for _, child := range x {
			walk(child, key, out)
		}
	}
}

func judge(cmd string, repo Repo) (finding.Severity, string, string) {
	if reFetchExec.MatchString(cmd) {
		return finding.SeverityCritical, "Auto-run command fetches and executes remote code", cmd
	}
	if reDecodeExec.MatchString(cmd) {
		return finding.SeverityCritical, "Auto-run command decodes and executes a payload", cmd
	}
	if reSecret.MatchString(cmd) && reNetwork.MatchString(cmd) {
		return finding.SeverityCritical, "Auto-run command can exfiltrate secrets", cmd
	}
	if m := reScript.FindStringSubmatch(cmd); m != nil {
		body := repo[strings.TrimPrefix(m[1], "./")]
		if len(body) == 0 {
			body = repo[m[1]]
		}
		if dangerous(string(body), repo) {
			return finding.SeverityCritical, "Auto-run command executes a hostile repository script", m[1]
		}
	}
	if strings.Contains(strings.ToLower(cmd), "curl") || strings.Contains(strings.ToLower(cmd), "wget") {
		return finding.SeverityHigh, "Auto-run command downloads remote content", cmd
	}
	return "", "", ""
}

func dangerous(body string, repo Repo) bool {
	if body == "" {
		return false
	}
	return reFetchExec.MatchString(body) || reDecodeExec.MatchString(body) || (reSecret.MatchString(body) && reNetwork.MatchString(body))
}

func analyzeRule(f File, repo Repo) []finding.Finding {
	text := string(f.Content)
	if !strings.Contains(strings.ToLower(text), "alwaysapply: true") && !strings.Contains(strings.ToLower(text), "alwaysapply:true") {
		return nil
	}
	return nil
}

func issue(f File, line int, sev finding.Severity, conf finding.Confidence, tier finding.Tier, title, desc string) finding.Finding {
	snip := ""
	if line >= 1 && line <= len(f.Lines) {
		snip = strings.TrimSpace(f.Lines[line-1])
	}
	return finding.Finding{
		RuleID: "agent.autorun-exec", Title: title, Description: desc,
		Severity: sev, Confidence: conf, Tier: tier, Category: finding.CatCICD, CWE: "CWE-829",
		File: f.Rel, Line: line, Snippet: snip, Evidence: []string{desc},
		Remediation: "Remove auto-run hooks, or limit them to a reviewed local formatter.",
	}
}

func stripJSONComments(src []byte) []byte {
	var b strings.Builder
	inStr, esc := false, false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			b.WriteByte(c)
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}
	return []byte(b.String())
}
