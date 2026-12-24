package iac

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aditya-c7/scanbase/internal/cfgparse"
	"github.com/aditya-c7/scanbase/internal/finding"
)

func run(files ...cfgparse.File) (map[string]finding.Finding, Result) {
	res := Analyze(files)
	got := map[string]finding.Finding{}
	for _, f := range res.Findings {
		got[f.RuleID] = f
	}
	return got, res
}

func want(t *testing.T, got map[string]finding.Finding, rules ...string) {
	t.Helper()
	for _, r := range rules {
		if _, ok := got[r]; !ok {
			t.Errorf("missing %s in %v", r, keys(got))
		}
	}
}

func none(t *testing.T, got map[string]finding.Finding, rules ...string) {
	t.Helper()
	for _, r := range rules {
		if f, ok := got[r]; ok {
			t.Errorf("unexpected %s at %s:%d", r, f.File, f.Line)
		}
	}
}

func keys(m map[string]finding.Finding) []string {
	var k []string
	for r := range m {
		k = append(k, r)
	}
	return k
}

// disk writes files into a temp dir and returns the Dockerfile as scanned.
func disk(t *testing.T, docker string, extra map[string]string) cfgparse.File {
	t.Helper()
	dir := t.TempDir()
	for n, c := range extra {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := cfgparse.NewFile("Dockerfile", docker)
	f.Path = filepath.Join(dir, "Dockerfile")
	return f
}

const badDocker = `FROM node:latest
COPY . .
ADD https://example.com/x.tar.gz /tmp/
RUN wget -qO- https://get.example.com \\
    | sh
RUN chmod -R 777 /app
ENV API_SECRET=supersecret
`

func TestDockerfile(t *testing.T) {
	got, _ := run(disk(t, badDocker, map[string]string{".env": "A=1"}))
	want(t, got, "docker.latest-tag", "docker.copy-all-leaks-env", "docker.add-remote", "docker.remote-pipe-shell", "docker.chmod-777", "docker.secret-env", "docker.missing-user")
	if got["docker.remote-pipe-shell"].Line != 4 {
		t.Errorf("continuation line %d", got["docker.remote-pipe-shell"].Line)
	}
	got, _ = run(disk(t, badDocker, nil))
	want(t, got, "docker.copy-all-no-ignore")
}

func TestDockerfileNegatives(t *testing.T) {
	got, _ := run(disk(t, `FROM golang:1.22@sha256:abc AS build
USER root
ENV API_SECRET=
ARG TOKEN=$BUILD_TOKEN
ENV PASSWORD_FILE=/run/secrets/pw
COPY . .
FROM gcr.io/distroless/static@sha256:def
COPY --from=build /app /app
USER 65532
`, map[string]string{".env": "A=1", ".dockerignore": ".env*\n.git\n"}))
	if len(got) != 0 {
		t.Errorf("want nothing, got %v", keys(got))
	}
}

func TestNpmrcNeedsACredential(t *testing.T) {
	const src = "FROM a:1\nCOPY .npmrc .\nCOPY . .\nUSER app\n"
	got, _ := run(disk(t, src, map[string]string{".npmrc": "legacy-peer-deps=true\n", ".dockerignore": ".git\n"}))
	none(t, got, "docker.secret-copy", "docker.copy-all-leaks-env")
	got, _ = run(disk(t, src, map[string]string{".npmrc": "//registry.npmjs.org/:_authToken=npm_abc123\n", ".dockerignore": ".git\n"}))
	want(t, got, "docker.secret-copy", "docker.copy-all-leaks-env")
}

func TestCompose(t *testing.T) {
	got, res := run(cfgparse.NewFile("docker-compose.yml", `services:
  db:
    image: postgres:16
    ports: ["5432:5432"]
    environment:
      POSTGRES_HOST_AUTH_METHOD: trust
      POSTGRES_PASSWORD: password
  app:
    build: ./api
    privileged: true
    ports:
      - "${PORT:-8080}:8080"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
  cache:
    image: redis
    network_mode: host
`))
	want(t, got, "compose.db-exposed", "compose.db-no-auth", "compose.default-creds", "compose.privileged", "compose.docker-sock", "compose.host-namespace")
	if len(res.Services) != 3 || res.Services[1].Dockerfile != "api/Dockerfile" || !res.Services[1].Public {
		t.Errorf("services %+v", res.Services)
	}
	for _, src := range []string{
		"services:\n  db:\n    image: postgres\n    ports: [\"127.0.0.1:5432:5432\"]\n",
		"services:\n  db:\n    image: postgres\n    expose: [\"5432\"]\n",
	} {
		got, _ = run(cfgparse.NewFile("compose.yaml", src))
		none(t, got, "compose.db-exposed")
	}
}

func TestKubernetes(t *testing.T) {
	got, res := run(cfgparse.NewFile("k8s/all.yaml", `apiVersion: apps/v1
kind: Deployment
metadata: {name: demo}
spec:
  template:
    metadata: {labels: {app: demo}}
    spec:
      hostPID: true
      hostNetwork: true
      volumes:
        - name: s
          hostPath: {path: /var/run/docker.sock}
      containers:
        - name: app
          image: demo:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
            capabilities: {add: [SYS_ADMIN]}
---
apiVersion: v1
kind: Service
metadata: {name: cache}
spec:
  type: LoadBalancer
  selector: {app: demo}
  ports: [{port: 6379}]
`))
	want(t, got, "k8s.privileged", "k8s.priv-esc", "k8s.host-pid-ipc", "k8s.host-network", "k8s.hostpath-sensitive", "k8s.dangerous-caps", "k8s.run-as-root", "k8s.latest-tag", "k8s.datastore-exposed")
	if len(res.Services) != 1 || !res.Services[0].Public {
		t.Errorf("services %+v", res.Services)
	}
	got, _ = run(cfgparse.NewFile("k8s/ok.yaml", `apiVersion: v1
kind: Pod
metadata: {name: ok, annotations: {note: "privileged: true"}}
spec:
  securityContext: {runAsNonRoot: true}
  containers:
    - name: app
      image: demo:1.2.3 # privileged: true
      securityContext: {allowPrivilegeEscalation: false}
`))
	if len(got) != 0 {
		t.Errorf("want nothing, got %v", keys(got))
	}
}

func TestTerraform(t *testing.T) {
	got, _ := run(cfgparse.NewFile("main.tf", `
# cidr_blocks = ["0.0.0.0/0"]
resource "aws_security_group" "x" {
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket_acl" "b" { acl = "public-read" }
provider "aws" {
  access_key = "literal-access-key-value"
}
resource "aws_db_instance" "d" {
  publicly_accessible = true
  storage_encrypted   = false
  password            = var.db_password
}
`))
	want(t, got, "tf.open-sensitive-ingress", "tf.s3-public-acl", "tf.hardcoded-secret", "tf.db-public", "tf.unencrypted-storage")
	if got["tf.open-sensitive-ingress"].Severity != finding.SeverityHigh {
		t.Error("ssh ingress is high")
	}
	got, _ = run(cfgparse.NewFile("main.tf", `
resource "aws_security_group" "x" {
  ingress {
    from_port = 0
    to_port = 65535
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`))
	if got["tf.open-sensitive-ingress"].Severity != finding.SeverityCritical {
		t.Error("open range is critical")
	}
	got, _ = run(cfgparse.NewFile("main.tf", `
variable "allowed" {}
resource "aws_security_group" "x" {
  ingress {
    from_port = 443
    to_port = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 22
    to_port = 22
    cidr_blocks = [var.allowed]
  }
  egress {
    from_port = 0
    to_port = 0
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
module "bucket" { source = "x/y" }
resource "aws_db_instance" "d" { password = var.db_password }
`))
	if len(got) != 0 {
		t.Errorf("want nothing, got %v", keys(got))
	}
}
