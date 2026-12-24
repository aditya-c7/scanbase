package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/aditya-c7/scanbase/internal/engine"
)

const configTemplate = `# scanbase configuration. Unknown keys are errors.
version: 1
severity: low
fail_on: high
max_findings: 0
%signore_paths: []
disable_rules: []
show_review: false
osv: false
git_history: false
diff:
  base: origin/main
fix:
  allow_unsafe: false
custom_rules: []
taint:
  sources: []
  sinks: []
`

// Actions are pinned to full commit SHAs.
const workflowTemplate = `name: scanbase
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: '1.26'
          cache: false
      - run: go install github.com/aditya-c7/scanbase/cmd/scanbase@latest
      - name: Pull request scan
        if: github.event_name == 'pull_request'
        run: scanbase scan . --diff "origin/$BASE_REF" --fail-on high --format sarif -o scanbase.sarif
        env:
          BASE_REF: ${{ github.base_ref }}
      - name: Full scan
        if: github.event_name != 'pull_request'
        run: scanbase scan . --fail-on high --format sarif -o scanbase.sarif
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: always() && hashFiles('scanbase.sarif') != ''
        with:
          sarif_file: scanbase.sarif
          category: scanbase
`

func cmdInit(args []string) int {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	force := flags.Bool("force", false, "overwrite existing files")
	withBaseline := flags.Bool("with-baseline", false, "accept current findings in .scanbase-baseline.json")
	ci := flags.Bool("ci", true, "write the GitHub Actions workflow")
	pos, code, ok := parse(flags, args)
	if !ok {
		return code
	}
	root, code, ok := rootOf(pos)
	if !ok {
		return code
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "init: %s is not a directory\n", root)
		return exitUsage
	}
	baselineLine := ""
	if *withBaseline {
		baselineLine = "baseline: .scanbase-baseline.json\n"
	}
	files := map[string]string{".scanbase.yaml": fmt.Sprintf(configTemplate, baselineLine)}
	order := []string{".scanbase.yaml"}
	if *ci {
		name := filepath.Join(".github", "workflows", "scanbase.yml")
		files[name] = workflowTemplate
		order = append(order, name)
	}
	// Check everything first so a refusal writes nothing.
	for _, name := range order {
		path := root
		for _, part := range splitPath(name) {
			path = filepath.Join(path, part)
			info, err := os.Lstat(path)
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			if err != nil {
				return fail("init", err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				fmt.Fprintf(stderr, "init: %s is a symlink, not writing through it\n", path)
				return exitUsage
			}
		}
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil && !*force {
			fmt.Fprintf(stderr, "init: %s exists (use --force)\n", name)
			return exitUsage
		}
	}
	for _, name := range order {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fail("init", err)
		}
		if err := os.WriteFile(path, []byte(files[name]), 0o644); err != nil {
			return fail("init", err)
		}
		fmt.Fprintln(stdout, "wrote", path)
	}
	if *withBaseline {
		res, err := engine.Scan(engine.ScanOptions{Root: root, GitHistoryDepth: -1})
		if err != nil {
			return fail("init", err)
		}
		path := filepath.Join(root, ".scanbase-baseline.json")
		if err := engine.SaveBaseline(path, res.Findings); err != nil {
			return fail("init", err)
		}
		fmt.Fprintf(stdout, "wrote %s (%d findings accepted)\n", path, len(res.Findings))
	}
	return exitOK
}

func splitPath(p string) []string {
	var parts []string
	for p != "." && p != string(filepath.Separator) && p != "" {
		parts = append([]string{filepath.Base(p)}, parts...)
		p = filepath.Dir(p)
	}
	return parts
}
