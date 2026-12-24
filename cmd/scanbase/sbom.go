package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aditya-c7/scanbase/internal/engine"
	"github.com/aditya-c7/scanbase/internal/report"
	"github.com/aditya-c7/scanbase/internal/sbom"
)

// cmdSBOM prints a CycloneDX 1.6 JSON bill of materials for a project.
func cmdSBOM(args []string) int {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	output := fs.String("output", "", "write to this file instead of stdout")
	fs.StringVar(output, "o", "", "shorthand for --output")
	stable := fs.Bool("stable", false, "reproducible output (no timestamp, content-derived serial)")
	excludeDev := fs.Bool("exclude-dev", false, "leave out development-only dependencies")
	format := fs.String("format", "cyclonedx", "sbom format: cyclonedx")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	root, code, ok := rootOf(pos)
	if !ok {
		return code
	}
	if *format != "cyclonedx" {
		fmt.Fprintln(stderr, "sbom: only the cyclonedx format is supported")
		return exitUsage
	}
	inv, err := engine.Inventory(root)
	if err != nil {
		return fail("sbom", err)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		abs = root
	}
	name, version := filepath.Base(abs), ""
	var pj struct{ Name, Version string }
	if b, err := os.ReadFile(filepath.Join(abs, "package.json")); err == nil && json.Unmarshal(b, &pj) == nil && pj.Name != "" {
		name, version = pj.Name, pj.Version
	}
	doc, err := sbom.GenerateCycloneDX(inv.Packages, sbom.Options{Name: name, Version: version, ToolVersion: report.Version, Stable: *stable, ExcludeDev: *excludeDev})
	if err != nil {
		return fail("sbom", err)
	}
	doc = append(doc, '\n')
	if *output == "" {
		_, err = stdout.Write(doc)
	} else {
		err = os.WriteFile(*output, doc, 0o644)
	}
	if err != nil {
		return fail("sbom", err)
	}
	return exitOK
}
