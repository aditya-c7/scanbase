package sbom

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"testing"

	"github.com/aditya-c7/scanbase/internal/osv"
)

func TestCycloneDX(t *testing.T) {
	sri := "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
	pkgs := []osv.Package{
		{Name: "@scope/web", Version: "1.0.0", Ecosystem: "npm", LockDir: ".", Direct: true, Deps: []string{"ms@2.1.3"}, Integrity: sri},
		{Name: "ms", Version: "2.1.3", Ecosystem: "npm", LockDir: "."},
		{Name: "tsx", Version: "4.0.0", Ecosystem: "npm", LockDir: ".", Dev: true, Direct: true},
		{Name: "github.com/a/b", Version: "v1.2.3", Ecosystem: "Go", LockDir: "svc", Integrity: "h1:abc="},
	}
	a, err := GenerateCycloneDX(pkgs, Options{Name: "x", ToolVersion: "3.0.0", Stable: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateCycloneDX(pkgs, Options{Name: "x", ToolVersion: "3.0.0", Stable: true})
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("stable output differs", err)
	}
	var doc bom
	if err := json.Unmarshal(a, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Version != 1 {
		t.Fatalf("header %#v", doc)
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(doc.SerialNumber) {
		t.Fatal(doc.SerialNumber)
	}
	refs := map[string]component{}
	for _, c := range doc.Components {
		refs[c.BOMRef] = c
		if c.Type != "library" || c.Name == "" {
			t.Fatalf("%#v", c)
		}
	}
	web := refs["pkg:npm/%40scope/web@1.0.0"]
	if web.Scope != "required" || len(web.Hashes) != 1 || web.Hashes[0].Alg != "SHA-512" || len(web.Hashes[0].Content) != 128 {
		t.Fatalf("web=%#v", web)
	}
	if refs["pkg:npm/tsx@4.0.0"].Scope != "excluded" || len(refs["pkg:golang/github.com/a/b@v1.2.3"].Hashes) != 0 || len(refs) != 4 {
		t.Fatalf("%#v", refs)
	}
	if len(doc.Dependencies) != 5 {
		t.Fatalf("every component needs a dependency entry: %#v", doc.Dependencies)
	}
	for _, d := range doc.Dependencies {
		if d.Ref == web.BOMRef && (len(d.DependsOn) != 1 || d.DependsOn[0] != "pkg:npm/ms@2.1.3") {
			t.Fatalf("edges %#v", d)
		}
	}
}
