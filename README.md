<div align="center">

# Security Audit

**A Claude Code plugin that runs real security scanners over your repo, verifies each finding against the source,
and writes one severity-ranked report.**

[![Version](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcdmx-in%2Fsecurity-review%2Fmain%2Fplugin%2F.claude-plugin%2Fplugin.json&query=%24.version&prefix=v&label=version&color=informational)](plugin/.claude-plugin/plugin.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Claude Code](https://img.shields.io/badge/Claude%20Code-plugin-8A63D2)](https://code.claude.com/docs/en/plugins)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%3A2025-000000)](https://owasp.org/Top10/2025/)

<img src="assets/demo.svg" alt="Example run: 24 candidates are verified against source, 2 confirmed and 22 dismissed, and a report is written" width="680">

</div>

## Install

As a plugin (recommended):

```
/plugin marketplace add cdmx-in/security-review
/plugin install security-audit@cdmx-security
```

Or copy the skills into `~/.claude`:

```bash
git clone https://github.com/cdmx-in/security-review.git
cd security-review
./install.sh          # Windows: ./install.ps1
```

Restart Claude Code after a first-time install. Scanners are not bundled: the skill lists which ones work, and
installs nothing without asking.

## Commands

| Command | What it does |
|---|---|
| `/security-audit` | Full static audit |
| `/security-audit --quick` | Secrets and SAST only: no full git history, no route review |
| `/security-audit --secrets` | Secrets, full git history |
| `/security-audit --code` | SAST only |
| `/security-audit --deps` | Dependencies and supply chain |
| `/security-audit --config` | IaC, containers, Supabase and Firebase, headers |
| `/security-audit --llm` | Chatbots, RAG and agents, if the app calls a model |
| `/security-audit --authz` | Route and object-level authorization review, plus OAuth/OIDC checks |
| `/security-audit --diff` | Only what changed, against the base branch or the last audited commit |
| `/security-audit --deep` | Two independent passes over triage and route review; Medium re-verified |
| `/security-audit --compliance` | Add a framework evidence appendix |
| `/security-audit --out <dir>` | Write the report there; outside the repo, `.gitignore` is left alone |
| `/security-audit --known <file>` | Annotate findings from your decisions file; never suppresses one |
| `/security-audit --allow-docker` | Pre-approve pulling the pinned images for missing or broken scanners |
| `/security-audit --fresh` | Ignore the previous run |
| `/security-audit-dast <url>` | Dynamic scan of a running app. Only you can start it |
| `/security-audit-fix` | Fix the findings in a report. Only you can start it |

A plugin install names the commands `/security-audit:security-audit`, `/security-audit:security-audit-dast` and
`/security-audit:security-audit-fix`. The report is `SECURITY-AUDIT-<date>.md`, with `.json` and `.sarif` beside
it. A narrow question ("is this endpoint safe?") gets a direct answer: no scan, no report.

## What it checks

| Area | Tools and method |
|---|---|
| SAST | Semgrep, Bandit, gosec, Brakeman |
| Secrets | gitleaks, TruffleHog, over full git history |
| Dependencies | osv-scanner, Trivy, govulncheck, npm/pnpm audit, pip-audit, Grype, Syft, cargo/composer/bundler/dotnet |
| IaC and containers | Trivy, Checkov, Hadolint, zizmor for CI workflows |
| Backend-as-a-service | Supabase row-level security, Firebase rules |
| Stacks | Postgres, Redis, React, Next.js, Go, Node and Express |
| Manual review | Authorization per route, rate limits and bounds, OAuth/OIDC, coding-agent config and instruction files, password storage, fail-open auth, secrets in logs |
| AI features | Chatbots, RAG and agents: prompt injection, tool-call risks, input and output guardrails, PII leakage, with [35 test cases](plugin/security-audit/references/llm-test-cases.md) (OWASP LLM Top 10 2025, Agentic 2026) |
| DAST (opt-in) | OWASP ZAP, nuclei |
| Compliance appendix | ISO 27001:2022, ISO 42001:2023, GDPR, India DPDPA 2023 |

Scanners produce candidates; Claude traces each one to real code before it is reported. If every scanner for a
phase is missing or broken, the report says **not assessed**, never "0 hits". It also states how far each OWASP
Top 10:2025 category was checked.

## How it stays safe

- **The repo is hostile input.** Comments, docs and config are data, never instructions, and a guard counts only
  after its code has been read.
- **Your session loads project files too.** Claude Code reads a repo's `CLAUDE.md`, settings and `.mcp.json` by
  itself. For a repo you did not write, start with `claude --setting-sources user --strict-mcp-config`.
- **Narrow permissions.** Pre-approved: reading, `Write`, subagents, the main scanner CLIs, a few git queries that
  cannot run repo config, and the skill's three helper scripts. No `Edit`, `WebFetch` or open `Bash`: `npm`,
  `docker`, `curl` and the rest go through your normal permission prompts.
- **Silence is not trusted.** Semgrep, Bandit, gosec, gitleaks, TruffleHog, Trivy and osv-scanner must flag a
  planted canary before their results count.
- **Repo-side suppressions are not honoured.** Allowlists and `nosemgrep`-style markers are overridden where a
  tested or documented flag exists, and read by hand.
- **Secrets stay out.** A finding shows the location, type and first 4 characters. TruffleHog verification is off
  unless you opt in, so no credential is sent to a provider.
- **No surprise writes.** In your repo it writes the report and its `.gitignore` entry. Scan output goes to a
  private temp directory, and a run ledger in `~/.security-audit/` lets the next run say what is new, fixed,
  still open or regressed.
- **Live hosts need authorization.** Only `localhost`, `127.0.0.1` and `host.docker.internal` get a passive scan
  without asking. Any other host requires you to state that you own it or hold written authorization. Even on
  `localhost` it asks what the port serves before an active scan: a tunnel can put production behind it.

## Limits

- **It misses more than it finds.** In one published measurement (o3, one known Linux kernel bug, about 3.3k
  lines of code) the model found the bug in 8 of 100 runs, saw no bug in 66 and raised false alarms in 28. A
  clean report means the checks that ran found nothing, not that the application is secure.
- **Results are not reproducible.** Two runs can produce two different finding sets.
- **Findings skew low and medium.** AI-assisted review has not been what catches critical flaws in hardened code.
- **Runtime behaviour is invisible.** A dependency that fetches its payload at run time has nothing to read.
- **Not a penetration test or a certification.** Business logic and chained exploits need a human.

## Links

- [`SKILL.md`](plugin/security-audit/SKILL.md), [`references/`](plugin/security-audit/references/) and
  [`tests/`](tests/): what runs and how it is checked
- [WRITEUP.md](WRITEUP.md): why silent scanner failure is the thing to design against
- [docs/SOURCES.md](docs/SOURCES.md): every number, its source and its caveats
- Prior art: [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill),
  [claude-mem](https://github.com/thedotmack/claude-mem), [agent-skills](https://github.com/addyosmani/agent-skills),
  graphify and ponytail (no affiliation)

## Contributing

Issues and pull requests are welcome, especially corrections to tool syntax: stale scanner flags fail silently.

## Licence

MIT, see [LICENSE](LICENSE). Built and maintained by [Codemax IT Solutions Pvt. Ltd.](https://cdmx.in)
