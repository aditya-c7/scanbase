package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseManifests(t *testing.T) {
	files := []Manifest{
		{Path: "go.mod", Rel: "go.mod", Content: []byte("module x\nrequire github.com/foo/bar v1.2.3\n"), Lines: []string{"module x", "require github.com/foo/bar v1.2.3"}},
		{Path: "package.json", Rel: "package.json", Content: []byte(`{"dependencies":{"lodash":"4.17.20"}}`)},
		{Path: "requirements.txt", Rel: "requirements.txt", Content: []byte("django==3.2.0\n"), Lines: []string{"django==3.2.0"}},
	}
	pkgs := ParseManifests(files)
	if len(pkgs) < 3 {
		t.Fatalf("pkgs=%#v", pkgs)
	}
}

func TestAuditMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req queryBatchReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		resp := queryBatchResp{}
		resp.Results = make([]struct {
			Vulns []vulnRecord `json:"vulns"`
		}, len(req.Queries))
		if len(resp.Results) > 0 {
			v := vulnRecord{ID: "GHSA-test", Summary: "bad", Aliases: []string{"CVE-2020-0001"}}
			v.Severity = append(v.Severity, struct {
				Type  string `json:"type"`
				Score string `json:"score"`
			}{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
			resp.Results[0].Vulns = append(resp.Results[0].Vulns, v)
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Endpoint: srv.URL}
	fs, err := c.Audit(context.Background(), []Package{{Name: "lodash", Version: "4.17.20", Ecosystem: "npm", File: "package.json"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Title == "" {
		t.Fatalf("findings=%#v", fs)
	}
	if fs[0].Severity != "critical" {
		t.Fatalf("expected CVSS critical, got %s evidence=%v", fs[0].Severity, fs[0].Evidence)
	}
}

func TestCVSSAndLockfiles(t *testing.T) {
	score, ok := BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if !ok || score < 9.0 {
		t.Fatalf("cvss score=%v ok=%v", score, ok)
	}
	if SeverityFromCVSS(score) != "critical" {
		t.Fatal(SeverityFromCVSS(score))
	}
	files := []Manifest{
		{Path: "package-lock.json", Rel: "package-lock.json", Content: []byte(`{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/lodash":{"version":"4.17.20","dev":false}}}`)},
		{Path: "bun.lock", Rel: "bun.lock", Content: []byte("{\n  // bun\n  \"packages\": {\n    \"lodash\": [\"lodash@4.17.21\", \"\", {}, \"\"]\n  }\n}\n")},
		{Path: "package.json", Rel: "package.json", Content: []byte(`{"dependencies":{"lodash":"^4.17.0"}}`)},
	}
	pkgs, drift := ResolvePackages(files)
	if len(pkgs) < 2 {
		t.Fatalf("pkgs=%#v", pkgs)
	}
	for _, p := range pkgs {
		if p.Unresolved {
			t.Fatalf("lockfile present but manifest range used: %#v", p)
		}
	}
	if len(drift) == 0 {
		t.Fatalf("expected lockfile drift, pkgs=%#v", pkgs)
	}
}
