package engine

import (
	"path"
	"strings"
)

// Incomplete is one reason a scan could not finish looking.
type Incomplete struct {
	Component string `json:"component"`
	Reason    string `json:"reason"`
}

func (r ScanResult) IsIncomplete() bool { return len(r.Incomplete) > 0 }

func addIncomplete(res *ScanResult, component, reason string) {
	for _, x := range res.Incomplete {
		if x.Component == component && x.Reason == reason {
			return
		}
	}
	res.Incomplete = append(res.Incomplete, Incomplete{Component: component, Reason: reason})
}

func skipAffectsCompleteness(s SkippedFile) bool {
	switch {
	case strings.Contains(s.Reason, "unreadable"):
		return true
	case strings.Contains(s.Reason, "larger than"):
		return true
	case strings.Contains(s.Reason, "binary"):
		return sourceExt(s.Path)
	}
	return true
}

func sourceExt(rel string) bool {
	switch strings.ToLower(path.Ext(rel)) {
	case ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".py",
		".yml", ".yaml", ".json", ".toml", ".tf", ".hcl":
		return true
	}
	base := strings.ToLower(path.Base(rel))
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, ".env")
}
