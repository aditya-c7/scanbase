# faultline

Blazing-fast, single-binary Go terminal hunter for **real bugs and security vulnerabilities**. Version 2.0.0 adds lexical context, lockfile-first OSV scoring, supply-chain checks, attack-surface mapping, toxic combinations, and an interactive shell. AST taint analysis for Go, high-signal polyglot rules, secret scanning, optional OSV and git-history modes, SARIF for CI, and an interactive TUI.

## Install

```bash
go install github.com/aditya-c7/faultline/cmd/faultline@latest
# or from a checkout:
go build -o bin/faultline ./cmd/faultline
```

## Quickstart

```bash
# see every detector fire on a bundled vulnerable sample
./bin/faultline demo

# scan a repo
./bin/faultline scan .
./bin/faultline scan . --format sarif > faultline.sarif
./bin/faultline scan . --format md > faultline-audit.md
./bin/faultline scan . --format html > faultline-audit.html
./bin/faultline scan . --severity high --fail-on high

# interactive shell (TTY) or findings browser
./bin/faultline
./bin/faultline shell .
./bin/faultline tui .
./bin/faultline demo --tui
```

## What it finds

**Go (AST + inter-procedural taint within a package)**  
SQL injection, command injection, path traversal, SSRF, XSS, open redirect, GORM `Raw`/`Where` injection. Traces record `Source → helper call/return → Sink`. Sanitizers (`strconv.Atoi`/`ParseInt`, `html.EscapeString`, `url.QueryEscape`, `filepath.Clean` + prefix check, parameterized SQL) suppress false positives.

**Go bugs**  
`defer` in loops, uncancelled contexts, handler goroutine leaks, `time.After` in `for/select`, copied mutex/WaitGroup, Slowloris (`ListenAndServe` / missing timeouts), unbounded `http.Client`, weak crypto/TLS, `math/rand` in token functions, insecure cookies, JWT `ParseUnverified` / hardcoded secrets / `alg=none`, world-writable modes, unchecked `Commit`/`WriteFile`/`Copy`/`Unmarshal`/`Close`.

**Polyglot**  
JS/TS: `eval`, `new Function`, `dangerouslySetInnerHTML`, interpolated `child_process`, SQL interpolation, `rejectUnauthorized: false`, wildcard CORS + credentials.  
Python: `eval`/`exec`, `pickle`, `yaml.load` without SafeLoader, `shell=True`, `verify=False`, formatted SQL.  
Docker/K8s: root user, `curl | sh`, secrets in ENV/ARG, `chmod 777`, `privileged`, `allowPrivilegeEscalation`.

**Secrets**  
AWS `AKIA…`, GitHub `ghp_` / `github_pat_`, Stripe `sk_live_`, OpenAI/Anthropic/xAI-style keys, PEM private keys, DB URLs with passwords, high-entropy assignments. Placeholders and `// faultline:ignore` are respected. `--git-history` scans recent patches.

**Dependencies**  
`--osv` parses `go.mod`, `package.json`, `requirements.txt` and queries [OSV.dev](https://osv.dev).

## Team workflow

```bash
# only lines changed vs main
faultline scan . --diff main --fail-on high

# freeze legacy debt, fail CI on new issues
faultline scan . --save-baseline .faultline-baseline.json
faultline scan . --baseline .faultline-baseline.json --fail-on high
```

`.faultline.yaml`:

```yaml
ignore_paths:
  - testdata/**
disable_rules:
  - go.http-no-timeout
custom_rules:
  - id: custom.todo
    pattern: DANGERZONE
    severity: high
    message: forbidden marker
taint:
  sources: ["MyInput"]
  sinks: ["Dangerous.Run"]
```

## TUI keys

| Key | Action |
| --- | --- |
| `j`/`k` | move |
| `/` | search |
| `1`–`5` | severity floor |
| `c` | cycle category |
| `f` | clear filters |
| `tab` | switch pane |
| `e` / `E` | export SARIF / JSON |
| `?` | help |
| `q` | quit |

## Output

`--format text` (default), `json`, `sarif` (SARIF 2.1.0), `md`, `html`.

Markdown and HTML are **executive pre-audit reports**: Security Grade A–F, residual/risk score, domain breakdown (Injection, Auth/Session, Crypto/TLS, Concurrency/DoS, Secrets, Dependencies/CVEs, Infra/Containers), OWASP Top 10 (2025) + CWE mapping, attack surface, a standards coverage matrix, and a Fix First remediation roadmap a founder or CTO can hand to the team.
