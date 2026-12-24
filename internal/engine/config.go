package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is loaded from .scanbase.yaml (schema version 1). Unknown keys are errors.
type Config struct {
	Version      int          `yaml:"version"`
	Severity     string       `yaml:"severity"`
	FailOn       string       `yaml:"fail_on"`
	MaxFindings  int          `yaml:"max_findings"`
	Baseline     string       `yaml:"baseline"`
	IgnorePaths  []string     `yaml:"ignore_paths"`
	DisableRules []string     `yaml:"disable_rules"`
	ShowReview   bool         `yaml:"show_review"`
	OSV          bool         `yaml:"osv"`
	GitHistory   bool         `yaml:"git_history"`
	Diff         DiffConfig   `yaml:"diff"`
	Fix          FixConfig    `yaml:"fix"`
	CustomRules  []CustomRule `yaml:"custom_rules"`
	Taint        TaintConfig  `yaml:"taint"`
}

// DiffConfig sets diff-mode defaults.
type DiffConfig struct {
	Base string `yaml:"base"`
}

// FixConfig sets autofix policy.
type FixConfig struct {
	AllowUnsafe bool `yaml:"allow_unsafe"`
}

// ErrConfig marks an invalid configuration file.
var ErrConfig = errors.New("invalid config")

func (c Config) validate() error {
	if c.Version != 0 && c.Version != 1 {
		return fmt.Errorf("version: unsupported value %d (want 1)", c.Version)
	}
	for _, kv := range [][2]string{{"severity", c.Severity}, {"fail_on", c.FailOn}} {
		if _, err := ParseSeverity(kv[1]); err != nil {
			return fmt.Errorf("%s: %w", kv[0], err)
		}
	}
	if c.MaxFindings < 0 {
		return errors.New("max_findings: must be 0 or more")
	}
	for i, r := range c.CustomRules {
		if r.ID == "" || r.Pattern == "" {
			return fmt.Errorf("custom_rules[%d]: id and pattern are required", i)
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			return fmt.Errorf("custom_rules[%d] %s: %w", i, r.ID, err)
		}
		if _, err := ParseSeverity(r.Severity); err != nil {
			return fmt.Errorf("custom_rules[%d] %s: %w", i, r.ID, err)
		}
	}
	return nil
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

// LoadConfig reads .scanbase.yaml from root if present.
func LoadConfig(root string) (Config, error) {
	var cfg Config
	candidates := []string{
		filepath.Join(root, ".scanbase.yaml"),
		filepath.Join(root, ".scanbase.yml"),
	}
	info, err := os.Stat(root)
	if err == nil && !info.IsDir() {
		dir := filepath.Dir(root)
		candidates = []string{
			filepath.Join(dir, ".scanbase.yaml"),
			filepath.Join(dir, ".scanbase.yml"),
		}
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return cfg, fmt.Errorf("%w %s: %v", ErrConfig, p, err)
		}
		return ParseConfig(data, filepath.Base(p))
	}
	return cfg, nil
}

// ParseConfig decodes and validates configuration bytes.
func ParseConfig(data []byte, name string) (Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("%w %s: %v", ErrConfig, name, err)
	}
	if err := cfg.validate(); err != nil {
		return cfg, fmt.Errorf("%w %s: %v", ErrConfig, name, err)
	}
	return cfg, nil
}

// Apply fills scan options the caller left unset from the configuration.
func (c Config) Apply(o *ScanOptions) {
	if o.MinSeverity == "" {
		o.MinSeverity, _ = ParseSeverity(c.Severity)
	}
	o.OSV = o.OSV || c.OSV
	o.GitHistory = o.GitHistory || c.GitHistory
	if o.Baseline == "" && c.Baseline != "" {
		o.Baseline = c.Baseline
		if !filepath.IsAbs(o.Baseline) {
			dir := o.Root
			if !isDir(dir) {
				dir = filepath.Dir(dir)
			}
			o.Baseline = filepath.Join(dir, o.Baseline)
		}
	}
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
