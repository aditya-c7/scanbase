package fix

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aditya-c7/scanbase/internal/finding"
)

// Suppress inserts a scanbase-ignore comment above the finding's line using the
// file's comment syntax.
func Suppress(root string, f finding.Finding, reason string) error {
	if st, err := os.Stat(root); err == nil && !st.IsDir() {
		root = filepath.Dir(root)
	}
	reason = strings.Join(strings.Fields(strings.NewReplacer("*/", "", "-->", "").Replace(reason)), " ")
	if reason == "" {
		return fmt.Errorf("a reason is required")
	}
	if strings.HasPrefix(f.RuleID, "secret.history.") || f.Line < 1 {
		return fmt.Errorf("%s has no source line; add it to the baseline instead", f.RuleID)
	}
	path, err := resolve(root, filepath.ToSlash(f.File))
	if err != nil {
		return fmt.Errorf("%s: %w", f.File, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	if f.Line > len(lines) {
		return fmt.Errorf("%s:%d is past the end of the file", f.File, f.Line)
	}
	target := string(lines[f.Line-1])
	indent := target[:len(target)-len(strings.TrimLeft(target, " \t"))]
	open, shut := "", ""
	base := filepath.Base(path)
	switch ext := strings.ToLower(filepath.Ext(path)); {
	case ext == ".go" || ext == ".js" || ext == ".ts" || ext == ".mjs" || ext == ".cjs" || ext == ".rs" || ext == ".java":
		open = "// "
	case (ext == ".jsx" || ext == ".tsx") && strings.HasPrefix(strings.TrimSpace(target), "<"):
		open, shut = "{/* ", " */}"
	case ext == ".jsx" || ext == ".tsx":
		open = "// "
	case ext == ".py" || ext == ".yaml" || ext == ".yml" || ext == ".sh" || ext == ".tf" || ext == ".toml" || ext == ".env" || ext == ".rb" || base == "Dockerfile" || strings.HasPrefix(base, "Dockerfile.") || strings.HasPrefix(base, ".env"):
		open = "# "
	case ext == ".html" || ext == ".vue" || ext == ".svelte":
		open, shut = "<!-- ", " -->"
	default:
		return fmt.Errorf("%s cannot hold comments; use the baseline instead", f.File)
	}
	eol := "\n"
	if strings.HasSuffix(target, "\r\n") {
		eol = "\r\n"
	}
	comment := indent + open + "scanbase-ignore " + f.RuleID + " -- " + reason + shut + eol
	at := 0
	for _, l := range lines[:f.Line-1] {
		at += len(l)
	}
	out := append(append(append([]byte(nil), data[:at]...), comment...), data[at:]...)
	if validate(f.File, data) == nil {
		if err := validate(f.File, out); err != nil {
			return fmt.Errorf("comment would break %s: %w", f.File, err)
		}
	}
	return writeAtomic(path, out, info.Mode().Perm())
}
