package engine

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/agentcfg"
	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/cicd"
	"github.com/aditya-c7/scanbase/internal/finding"
	"github.com/aditya-c7/scanbase/internal/iac"
	"github.com/aditya-c7/scanbase/internal/surface"
	"github.com/aditya-c7/scanbase/internal/unicodeguard"
	"github.com/aditya-c7/scanbase/internal/webcfg"
)

// configOwned reports files whose rules live in cicd and iac rather than polyglot.
func configOwned(rel string) bool {
	ext := strings.ToLower(path.Ext(rel))
	return ext == ".yml" || ext == ".yaml" || iac.IsDockerfile(rel)
}

// scanConfig runs the workflow, infrastructure and web configuration analyzers.
func scanConfig(files []File, cfg Config, surf surface.Report) ([]Finding, []iac.Service) {
	var in []cfgparse.File
	lines := map[string][]string{}
	for _, f := range files {
		if cfg.IgnoredPath(f.Rel) {
			continue
		}
		in = append(in, cfgparse.File{Path: f.Path, Rel: f.Rel, Content: f.Content, Lines: f.Lines})
		lines[f.Path] = f.Lines
	}
	var out []Finding
	repo := agentcfg.Repo{}
	for _, f := range in {
		repo[f.Rel] = f.Content
	}
	for _, f := range in {
		if cicd.Match(f.Rel) {
			out = append(out, cicd.Analyze(f)...)
		}
		if agentcfg.Match(f.Rel) {
			out = append(out, agentcfg.Analyze(agentcfg.File{Rel: f.Rel, Content: f.Content, Lines: f.Lines}, repo)...)
		}
		out = append(out, unicodeguard.Analyze(f.Rel, f.Content)...)
	}
	infra := iac.Analyze(in)
	out = append(out, infra.Findings...)
	out = append(out, webcfg.Analyze(in, surf)...)
	suppressInline(out, lines)
	return out, infra.Services
}

// suppressInline applies "scanbase:ignore" comments.
func suppressInline(fs []Finding, lines map[string][]string) {
	for i := range fs {
		if ig, ok := finding.IgnoreFor(lines[fs[i].File], fs[i].Line, fs[i].RuleID); ok {
			fs[i].Tier = finding.TierSuppressed
			fs[i].SuppressedReason = ig.Reason
			fs[i].Evidence = append(fs[i].Evidence, "suppressed: "+ig.Reason)
		}
	}
}

// mergeConfig appends config findings and drops reports of the same issue from two engines.
func mergeConfig(base, config []Finding) []Finding {
	at := func(f Finding) string { return fmt.Sprintf("%s:%d", filepath.Clean(f.File), f.Line) }
	cors := map[string]bool{}
	secretLines := map[string]bool{}
	for _, f := range config {
		if strings.HasPrefix(f.RuleID, "web.cors-") {
			cors[f.File] = true
		}
	}
	out := base[:0]
	for _, f := range base {
		// web.cors-* supersedes the older single-pattern JS rule.
		if strings.HasPrefix(f.RuleID, "js.cors") && cors[f.File] {
			continue
		}
		if f.Category == finding.CatSecret {
			secretLines[at(f)] = true
		}
		out = append(out, f)
	}
	for _, f := range config {
		switch f.RuleID {
		case "compose.secret-env", "k8s.secret-in-env", "tf.hardcoded-secret", "docker.secret-env":
			if secretLines[at(f)] {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}
