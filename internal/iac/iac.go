// Package iac audits Dockerfiles, Docker Compose, Kubernetes manifests and Terraform.
package iac

import (
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

// Service is a deployable unit (compose service or Kubernetes workload) used to link attack paths.
type Service struct {
	File       string // as reported on findings
	Rel        string
	Name       string // matches Finding.EnclosingSymbol
	Line       int
	Dockerfile string // root-relative path of the Dockerfile that builds it, if known
	Public     bool   // reachable from outside the host or cluster
	Datastore  bool
}

// Result carries findings and the services they belong to.
type Result struct {
	Findings []finding.Finding
	Services []Service
}

// IsDockerfile reports Dockerfile and Containerfile names.
func IsDockerfile(rel string) bool {
	b := strings.ToLower(path.Base(rel))
	if strings.HasSuffix(b, ".dockerignore") {
		return false
	}
	return b == "dockerfile" || b == "containerfile" || strings.HasPrefix(b, "dockerfile.") || strings.HasSuffix(b, ".dockerfile")
}

func isYAML(rel string) bool {
	e := path.Ext(rel)
	return e == ".yml" || e == ".yaml"
}

// Analyze audits every infrastructure file in files.
func Analyze(files []cfgparse.File) Result {
	files = append([]cfgparse.File(nil), files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Rel < files[j].Rel })
	var res Result
	var k8s cluster
	tfDirs := map[string][]cfgparse.File{}
	for _, f := range files {
		switch {
		case IsDockerfile(f.Rel):
			res.Findings = append(res.Findings, dockerfile(f)...)
		case isYAML(f.Rel):
			compose := false
			base := strings.ToLower(path.Base(f.Rel))
			for _, doc := range cfgparse.Docs(f.Content) {
				switch {
				case cfgparse.Str(cfgparse.Get(doc, "apiVersion")) != "" && cfgparse.Str(cfgparse.Get(doc, "kind")) != "":
					k8s.document(f, doc)
				case !compose && isComposeDoc(base, doc):
					compose = true
					composeFile(f, doc, &res)
				}
			}
		case path.Ext(f.Rel) == ".tf":
			d := path.Dir(f.Rel)
			tfDirs[d] = append(tfDirs[d], f)
		}
	}
	k8s.finish(&res)
	dirs := make([]string, 0, len(tfDirs))
	for d := range tfDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		res.Findings = append(res.Findings, terraform(tfDirs[d])...)
	}
	return res
}

func isComposeDoc(base string, doc *yaml.Node) bool {
	services := cfgparse.Pairs(cfgparse.Get(doc, "services"))
	if len(services) == 0 {
		return false
	}
	if strings.Contains(base, "compose") {
		return true
	}
	for _, s := range services {
		if cfgparse.Get(s.Val, "image") != nil || cfgparse.Get(s.Val, "build") != nil {
			return true
		}
	}
	return false
}

func onDisk(f cfgparse.File) string {
	if filepath.IsAbs(f.Path) {
		return filepath.Dir(f.Path)
	}
	return ""
}
