<div align="center">

# scanbase

### Terminal Security & Bug Audit Tool

*Find real vulnerabilities. Cut scanner noise. Fix safely.*

[![Go](https://img.shields.io/badge/Go-Single_Binary-00ADD8?logo=go&logoColor=white)](#install)
[![AST & Taint](https://img.shields.io/badge/Analysis-AST_%2B_Taint-2563EB)](#what-it-checks)
[![Supply Chain](https://img.shields.io/badge/Supply_Chain-OSV_%2B_SBOM-DC2626)](#what-it-checks)
[![Interactive Shell](https://img.shields.io/badge/Terminal-Interactive_Shell-0891B2)](#interactive-shell)
[![Standards](https://img.shields.io/badge/Standards-OWASP_2025_%2B_CWE-059669)](#what-it-checks)
[![CI Ready](https://img.shields.io/badge/CI-SARIF_2.1.0-F38020)](#ci-and-config)

</div>

## What it does

`scanbase` checks your code, dependencies, secrets and deployment files for security problems and bugs. It is one program that runs in your terminal.

Each result shows where the problem is, why it matters and how to fix it. Each one is also marked `confirmed`, `likely` or `review`, so you know what to look at first.

## Install

Needs Go 1.26 or newer.

```bash
git clone https://github.com/aditya-c7/scanbase.git
cd scanbase
CGO_ENABLED=0 go build -ldflags="-s -w" -tags "grammar_subset grammar_subset_javascript grammar_subset_typescript grammar_subset_tsx" -o scanbase ./cmd/scanbase
./scanbase demo
```

## Commands

| Command | What it does |
|---|---|
| `scanbase` | Open the interactive shell |
| `scanbase scan .` | Scan a folder |
| `scanbase scan . --osv` | Also look up known CVEs in your dependencies |
| `scanbase scan . --git-history` | Also look for secrets in old commits |
| `scanbase scan . --diff main` | Show only problems added since `main` |
| `scanbase scan . --staged` | Show only problems in staged changes |
| `scanbase fix .` | Preview safe fixes (`--apply` writes them) |
| `scanbase sbom .` | List your dependencies as CycloneDX 1.6 |
| `scanbase init .` | Add a config file and a GitHub Actions workflow |
| `scanbase baseline create .` | Save current results and track only new ones |
| `scanbase explain <rule>` | Explain a rule in plain words |
| `scanbase demo` | Try it on a sample vulnerable project |

Save a report with `--format html|md|json|sarif -o report.html`. Show hidden review items with `--show-review`.

## Interactive shell

Run `./scanbase` and type `/` to see commands.

| Command | What it does |
|---|---|
| `/scan`, `/rescan`, `/diff` | Scan everything or only changes |
| `/explain`, `/fix` | Understand and fix a result |
| `/surface`, `/supply`, `/deps`, `/combos`, `/secrets` | View one area |
| `/filter`, `/suppress`, `/show` | Narrow or hide results |
| `/baseline`, `/report` | Save results |

## What it checks

| Area | Checks |
|---|---|
| Code | Data flow analysis for Go, JavaScript, TypeScript and Python: injection, path traversal, SSRF, XSS and unsafe settings |
| Dependencies | npm, Python, Go, Rust and Ruby lockfiles with OSV, EPSS and CISA known exploited data |
| Supply chain | Install scripts, lookalike package names, unsafe sources and lockfile mismatches |
| Secrets | API keys, private keys and database URLs, including git history |
| CI and infrastructure | GitHub Actions, Docker, Compose, Kubernetes and Terraform |
| Web and API | Routes, cookies, CORS, webhooks and debug endpoints |
| Attack paths | Separate weaknesses that combine into a bigger risk |

## CI and config

```bash
# Fail a pull request on new confirmed High or Critical problems
scanbase scan . --diff origin/main --fail-on high --format sarif -o scanbase.sarif
```

Edit `.scanbase.yaml` to ignore paths, turn off rules or add your own. To skip one line, add a comment: `scanbase-ignore RULE -- reason`.

Code is not uploaded. `--osv` sends package names and versions to look up CVEs. `--verify-secrets` sends found keys to their own provider to check if they still work.

No scanner finds everything. Use `scanbase` alongside code review and testing.

## Tech stack

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![Bubble Tea](https://img.shields.io/badge/Bubble_Tea-TUI-EC4899)
![OSV](https://img.shields.io/badge/OSV.dev-CVE_API-2563EB)
![SARIF](https://img.shields.io/badge/SARIF-2.1.0-059669)
![OWASP](https://img.shields.io/badge/OWASP-Top_10_2025-DC2626)
