package fix

import "github.com/aditya-c7/scanbase/internal/engine"

// HygieneFiles lists the files under root that standalone fixers may inspect,
// honoring .gitignore and ignore_paths.
func HygieneFiles(root string) []string {
	cfg, err := engine.LoadConfig(root)
	if err != nil {
		return nil
	}
	files, err := engine.Walk(engine.WalkOptions{Root: root, RespectGitignore: true, SkipDemo: !engine.ShouldScanDemo(root)})
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range files {
		if !cfg.IgnoredPath(f.Rel) && !(cfg.Disabled("gha.permissions-missing") && cfg.Disabled("web.target-blank")) {
			out = append(out, f.Rel)
		}
	}
	return out
}
