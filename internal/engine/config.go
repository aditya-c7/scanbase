package engine

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is loaded from .faultline.yaml.
type Config struct {
	IgnorePaths  []string     `yaml:"ignore_paths"`
	DisableRules []string     `yaml:"disable_rules"`
	CustomRules  []CustomRule `yaml:"custom_rules"`
	Taint        TaintConfig  `yaml:"taint"`
}

// CustomRule is a user-defined regex rule.
type CustomRule struct {
	ID          string   `yaml:"id"`
	Pattern     string   `yaml:"pattern"`
	Severity    string   `yaml:"severity"`
	Message     string   `yaml:"message"`
	Languages   []string `yaml:"languages"`
	Remediation string   `yaml:"remediation"`
}

// TaintConfig adds project-specific sources and sinks.
type TaintConfig struct {
	Sources []string `yaml:"sources"`
	Sinks   []string `yaml:"sinks"`
}

// LoadConfig reads .faultline.yaml from root if present.
func LoadConfig(root string) (Config, error) {
	var cfg Config
	candidates := []string{
		filepath.Join(root, ".faultline.yaml"),
		filepath.Join(root, ".faultline.yml"),
	}
	info, err := os.Stat(root)
	if err == nil && !info.IsDir() {
		dir := filepath.Dir(root)
		candidates = []string{
			filepath.Join(dir, ".faultline.yaml"),
			filepath.Join(dir, ".faultline.yml"),
		}
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return cfg, err
		}
		return cfg, nil
	}
	return cfg, nil
}

func (c Config) Disabled(rule string) bool {
	for _, r := range c.DisableRules {
		if r == rule {
			return true
		}
	}
	return false
}

func (c Config) IgnoredPath(rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, p := range c.IgnorePaths {
		p = filepath.ToSlash(p)
		if ok, _ := filepath.Match(p, rel); ok {
			return true
		}
		if strings.HasSuffix(p, "/**") {
			prefix := strings.TrimSuffix(p, "/**")
			if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
				return true
			}
		}
		if strings.Contains(rel, strings.Trim(p, "*")) && strings.Contains(p, "*") {
			if ok, _ := filepath.Match(p, filepath.Base(rel)); ok {
				return true
			}
		}
	}
	return false
}

// ApplyCustomRules runs regex rules against a file.
func ApplyCustomRules(path, rel string, src []byte, rules []CustomRule) []Finding {
	lang := languageOf(path)
	lines := Lines(src)
	var out []Finding
	for _, rule := range rules {
		if rule.Pattern == "" || rule.ID == "" {
			continue
		}
		if len(rule.Languages) > 0 && !langAllowed(rule.Languages, lang) {
			continue
		}
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			continue
		}
		sev, err := ParseSeverity(rule.Severity)
		if err != nil || sev == "" {
			sev = SeverityMedium
		}
		for i, line := range lines {
			if HasIgnore(lines, i+1) {
				continue
			}
			if re.MatchString(line) {
				msg := rule.Message
				if msg == "" {
					msg = "custom rule " + rule.ID
				}
				out = append(out, Finding{
					RuleID:      rule.ID,
					Title:       msg,
					Description: msg,
					Severity:    sev,
					Confidence:  ConfidenceMedium,
					Category:    CatPolyglot,
					File:        rel,
					Line:        i + 1,
					Snippet:     strings.TrimSpace(line),
					Remediation: rule.Remediation,
				})
			}
		}
	}
	return out
}

func languageOf(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "js"
	case ".ts", ".tsx":
		return "ts"
	case ".yml", ".yaml":
		return "yaml"
	}
	base := filepath.Base(path)
	if base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") {
		return "docker"
	}
	return "other"
}

func langAllowed(list []string, lang string) bool {
	for _, l := range list {
		if strings.EqualFold(l, lang) {
			return true
		}
		if (l == "js" || l == "javascript") && (lang == "js" || lang == "ts") {
			return true
		}
	}
	return false
}
