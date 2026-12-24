# faultline

A single-binary Go security and bug audit tool for your terminal. Built for startups and teams who want real, exploitable findings without SAST noise.

## Install

```bash
git clone https://github.com/aditya-c7/faultline.git
cd faultline
go build -o faultline ./cmd/faultline
```

## Quick Start

```bash
# Launch the interactive terminal shell (with / slash commands)
./faultline

# Scan a repo with CVE lookup and git-history secret checks
./faultline scan . --osv --git-history

# Generate an executive HTML or Markdown audit report
./faultline scan . --osv --format html > audit-report.html
./faultline scan . --osv --format md > audit-report.md

# Try it on the built-in vulnerable sample
./faultline demo
```

## Interactive Shell Commands

Run `./faultline` (or `./faultline shell .`) and type `/` for autocomplete:

- `/scan` · `/rescan` · `/diff <ref>` — run or narrow a scan
- `/explain <id>` · `/fix <id>` — inspect evidence, taint trace, and patch preview
- `/surface` · `/supply` · `/deps` · `/combos` · `/secrets` — jump to a view
- `/filter` · `/suppress <id> [reason]` · `/show` — filter or triage findings
- `/report html|md|sarif|json` — export a report

## What It Checks

- **Go (AST + taint tracking):** SQLi, command injection, path traversal, SSRF, XSS, open redirect, JWT/TLS/crypto flaws, goroutine/context leaks, Slowloris, unchecked errors.
- **JS / TS / Python / Infra:** Import- and comment-aware checks for `child_process`, `eval`, SQL interpolation, unsafe CORS/TLS, `pickle`/`yaml.load`, Docker root/secrets, and privileged K8s pods.
- **Dependencies (`--osv`):** Lockfile-first CVE lookup (`package-lock.json`, `bun.lock`, `pnpm-lock.yaml`, `yarn.lock`, `go.mod`/`go.sum`) with CVSS severity and import reachability.
- **Supply Chain (offline):** Install scripts, typosquats, non-registry dependencies, obfuscated JS, and lockfile drift.
- **Secrets (`--git-history`):** Provider keys, PEMs, DB URLs, and high-entropy assignments, with test/placeholder files downgraded to `Review`.
- **Attack Surface & Toxic Combinations:** Maps routes, `0.0.0.0` binds, and unauthenticated endpoints, then flags compound risks (like exposed port + reachable CVE or hardcoded secret).

## CI Usage

```bash
# Scan only changes vs main and fail on High+ Confirmed/Likely issues
faultline scan . --diff main --fail-on high --format sarif > faultline.sarif

# Freeze existing issues and fail only on new ones
faultline scan . --save-baseline .faultline-baseline.json
faultline scan . --baseline .faultline-baseline.json --fail-on high
```

Configure `ignore_paths`, `disable_rules`, `custom_rules`, and custom `taint` sources/sinks in `.faultline.yaml`. Suppress one line inline with `// faultline-ignore RULE -- reason`.
