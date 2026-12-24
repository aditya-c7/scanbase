<div align="center">

# faultline

### Terminal Security & Bug Audit Tool

*Find real vulnerabilities. Cut scanner noise. Ship verified fixes.*

[![Go](https://img.shields.io/badge/Go-Single_Binary-00ADD8?logo=go&logoColor=white)](#install--run)
[![AST & Taint](https://img.shields.io/badge/Analysis-AST_%2B_Taint-2563EB)](#what-it-checks)
[![Supply Chain](https://img.shields.io/badge/Supply_Chain-Offline_%2B_OSV-DC2626)](#what-it-checks)
[![Interactive Shell](https://img.shields.io/badge/Terminal-Interactive_Shell-0891B2)](#interactive-shell)
[![Standards](https://img.shields.io/badge/Standards-OWASP_2025_%2B_CWE-059669)](#what-it-checks)
[![CI Ready](https://img.shields.io/badge/CI-SARIF_2.1.0-F38020)](#ci--config)

</div>

## What it does

`faultline` is a single-binary Go CLI and interactive terminal tool that audits codebases for security vulnerabilities, concurrency bugs, leaked secrets, vulnerable dependencies, and supply-chain risks.

Every finding carries concrete evidence, a confidence tier (`confirmed`, `likely`, `review`, `suppressed`), reachability status, and an additive `0-1000` priority score. Test fixtures, placeholder secrets, comments, and constant-literal calls are downgraded to `review` instead of inflating critical counts.

## Install & run

```bash
git clone https://github.com/aditya-c7/sec-audit.git
cd sec-audit
go build -o faultline ./cmd/faultline
```

```bash
# Open the interactive terminal shell
./faultline

# Scan a repository with lockfile CVE lookup and git-history secret checks
./faultline scan . --osv --git-history

# Export executive audit reports
./faultline scan . --osv --format html > audit-report.html
./faultline scan . --osv --format md > audit-report.md

# Run against the bundled vulnerable sample
./faultline demo
```

## Interactive shell

Run `./faultline` or `./faultline shell .` and type `/` for command completion.

| Command | Action |
|---|---|
| `/scan`, `/rescan`, `/diff <ref>` | Run a full scan or limit to git changes |
| `/explain <id>`, `/fix <id>` | View evidence, taint trace, and patch preview |
| `/surface`, `/supply`, `/deps`, `/combos`, `/secrets` | Switch to a focused audit view |
| `/filter`, `/suppress <id> [reason]`, `/show` | Filter findings or toggle review/suppressed items |
| `/report html\|md\|sarif\|json` | Export the current scan |

## What it checks

| Area | What faultline checks |
|---|---|
| Go AST & taint | Inter-procedural SQLi, command injection, path traversal, SSRF, XSS, open redirect, JWT/TLS/crypto flaws, goroutine and context leaks, Slowloris, unchecked errors |
| JS, TS & Python | Comment- and import-aware checks for `child_process`, `eval`, `new Function`, SQL interpolation, unsafe CORS/TLS, `pickle`, `yaml.load`, `shell=True` |
| Docker & Kubernetes | Root containers, `curl \| sh`, secrets in `ENV`/`ARG`, `chmod 777`, privileged pods, privilege escalation |
| Lockfile CVEs (`--osv`) | Resolved versions from `package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`/`go.sum`, and Python manifests with CVSS severity and import reachability |
| Supply chain | Lifecycle install scripts, typosquatted packages, non-registry (`git+`/`http`) dependencies, obfuscated JS, and lockfile drift |
| Secrets (`--git-history`) | Provider keys (AWS, GitHub, Stripe, OpenAI, Anthropic, xAI), PEM keys, DB URLs, and high-entropy assignments with test-path and placeholder downgrades |
| Attack surface & combos | HTTP/WS routes, `0.0.0.0` binds, unauthenticated endpoints, and compound attack paths (exposed port + reachable CVE, exposed secret, unauth route + injection) |

## CI & config

```bash
# Gate PRs on new High+ issues and upload SARIF
faultline scan . --diff main --fail-on high --format sarif > faultline.sarif

# Save and compare against a baseline
faultline scan . --save-baseline .faultline-baseline.json
faultline scan . --baseline .faultline-baseline.json --fail-on high
```

Use `.faultline.yaml` for `ignore_paths`, `disable_rules`, `custom_rules`, and custom `taint` sources/sinks. Suppress a single line with `// faultline-ignore RULE -- reason`.

## Tech stack

![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![Bubble Tea](https://img.shields.io/badge/Bubble_Tea-TUI-EC4899)
![OSV](https://img.shields.io/badge/OSV.dev-CVE_API-2563EB)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-059669)
![OWASP](https://img.shields.io/badge/OWASP-Top_10_2025-DC2626)
