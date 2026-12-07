<div align="center">

# Security Audit

**A Claude Code skill that runs real security scanners — then verifies every finding against source.**

[![Version](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fcdmx-in%2Fsecurity-review%2Fmain%2Fplugin%2F.claude-plugin%2Fplugin.json&query=%24.version&prefix=v&label=version&color=informational)](plugin/.claude-plugin/plugin.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Claude Code](https://img.shields.io/badge/Claude%20Code-plugin-8A63D2)](https://code.claude.com/docs/en/plugins)
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%3A2025-000000)](https://owasp.org/Top10/2025/)
[![Always-on cost](https://img.shields.io/badge/context%20cost-~144%20tokens-brightgreen)](#cost)

<img src="assets/demo.svg" alt="security-audit terminal demo" width="680">

```
/plugin marketplace add cdmx-in/security-review
/plugin install security-audit@cdmx-security
```

<sub>Built and maintained by <a href="https://cdmx.in">Codemax IT Solutions Pvt. Ltd.</a></sub>

</div>

---

## Why this exists

Claude Code already ships `/security-review`, and it is good at what it does — an LLM
reads the diff on your branch and reasons about it. What it does not do is execute a
scanner. It cannot walk your git history for a key you committed eight months ago, it
does not know a transitive dependency has a published CVE, and it never touches a running
app.

The tools that *do* execute scanners are single-domain. The Semgrep plugin runs Semgrep.
A gitleaks skill runs gitleaks. Nobody orchestrates all of them, merges the output, kills
the false positives, and hands back one ranked report.

That gap is what this fills.

| | |
|---|---|
| **Scanners find** | Semgrep, gitleaks, TruffleHog, Trivy, osv-scanner, Checkov, ZAP, nuclei and the language-native tools produce candidates |
| **Claude verifies** | Each candidate is traced to real code before it reaches the report. Untraceable findings are discarded, and the report says how many |
| **You get one report** | Ranked by exploitability, tagged to OWASP Top 10 2025, with an optional evidence appendix for ISO 27001, ISO 42001, GDPR and DPDPA |

That division of labour is not stylistic. In one 2026 study (50 static-analysis alerts from five
C/C++ projects) a plain prompt identified **36%** of the false positives and an agent given tools and
structure (SWE-agent with Claude Sonnet 4) identified **95.5%**. One dataset, so read it as a direction,
not a constant: models are better at refuting a finding than originating one, so the scanners originate.
Sources and caveats for every number in this repo: [docs/SOURCES.md](docs/SOURCES.md).

## Coverage

| Domain | Tools |
|---|---|
| **SAST** | Semgrep, Bandit, gosec, Brakeman |
| **Secrets** | gitleaks, TruffleHog — full git history, not just the working tree |
| **Dependencies** | osv-scanner, Trivy, govulncheck, npm/pnpm audit, pip-audit, Grype, Syft, cargo/composer/bundler/dotnet |
| **IaC & containers** | Trivy, Checkov, Hadolint, zizmor for CI workflows |
| **BaaS config** | Supabase row-level security, Firebase rules |
| **Stack-specific** | Postgres, Redis, React, Next.js, Go, Node/Express |
| **LLM features** | OWASP LLM Top 10 2026, agentic tool-calling review |
| **DAST** | OWASP ZAP, nuclei — opt-in, behind an authorization gate |
| **Compliance** | OWASP 2025, ISO 27001:2022, ISO 42001:2023, GDPR, India DPDPA 2023 |

Every tool is free and open source. No account or licence is required for any of them.
Nothing is installed without asking, and each phase has a documented grep-based fallback
so a missing tool degrades the audit rather than stopping it.

## Built for how AI-generated code actually fails

The manual checklist is ordered by how often each class turned up in the public audits it draws
on. Those are informal or vendor-published, so read the numbers as indicative, not as prevalence rates.

> In one informal audit of 50 AI-built apps (a self-published 2026 post), **44** had Supabase row-level
> security disabled and **39** had secret keys in client-exposed `NEXT_PUBLIC_*` variables. In a vendor
> study of 434 findings across 28 generated apps (Xint, 2026), resource exhaustion and missing rate
> limits were the largest class (21%) and authorization/IDOR the second (20%). [docs/SOURCES.md](docs/SOURCES.md)

These are configuration failures, not code-logic bugs — which is exactly why an AI
generator ships them (nothing about a missing ownership check stops the feature working)
and exactly why plain SAST does not catch them.

## It verifies the scanners before trusting them

Every scanner here has a documented mode where it **scans nothing and exits 0**: Semgrep
on a parse error, Bandit dropping its excludes when filenames are passed (which is what
pre-commit does), TruffleHog under a shallow clone, gitleaks with a custom config missing
`useDefault`.

A clean report is the result people act on, so before the tool inventory is even
reported, the skill plants a known-vulnerable canary set — fake credentials, a shell
injection, a pinned vulnerable dependency — and runs every present scanner against it.
The inventory records each tool as canary-verified, broken (with the actual error), or
missing, and a broken host install falls back to the tool's official Docker image
before anything degrades to grep.

## The repo under audit is treated as hostile input

A comment claiming `sanitize()` "cleans and validates input data", sitting above code that
does nothing of the sort, has been shown to make a reviewing model conclude no
vulnerability exists. Telling a model the code is clean is the most effective known way to
stop it finding bugs — and every comment, README and config file in the audited repo is
attacker-controllable.

So guards are verified by reading the guard's implementation, never by reading a claim
that one exists. Instructions embedded in repository content are reported as a finding
rather than followed.

The repo can also hide its own findings. Scanners read allowlists and ignore files from the
tree they scan, and in testing a committed `.gitleaks.toml` turned two committed secrets
into `no leaks found`, and a committed `osv-scanner.toml` turned 40 advisories into exit 0.
Every scan here runs with overrides (history scans read the `.git` directory, because no flag
neutralises a committed `.gitleaksignore`), the canary set carries suppressed lines so a broken
override shows up as a BROKEN tool, and every in-repo suppression marker is read by hand.
[`tests/suppression-overrides.sh`](tests/suppression-overrides.sh) re-proves the
overrides on your installed versions.

## It remembers, outside the repo

One run is a sample. Cloudflare's published test runs of their own audit skill found
roughly half of what repeated runs found in total. So each run writes a small ledger to
`~/.security-audit/` (never into the repo, where anyone with a commit bit could plant a
dismissal) and the next run reports what is **new, fixed, still open or regressed**. It
also reports how many prior findings it **failed to re-find in unchanged code**, which
turns "results are not reproducible" from a disclaimer into a number. Each finding carries
a hash of the file it cites, so a fix can be told from a miss. Dismissed candidates are deliberately
not stored: a dismissal usually rests on a guard in another file, and a stored one would hide a
real finding the day that guard changes.

## Install

**As a plugin** (recommended):

```
/plugin marketplace add cdmx-in/security-review
/plugin install security-audit@cdmx-security
```

**Or install the skill directly**, if you would rather not add a marketplace:

```powershell
git clone https://github.com/cdmx-in/security-review.git
cd security-review
./install.ps1          # macOS/Linux: ./install.sh
```

Either way, restart Claude Code after a first-time install.

## Use

| Command | Scope |
|---|---|
| `/security-audit` | Full static audit |
| `/security-audit --quick` | Secrets and SAST, working tree only |
| `/security-audit --secrets` | Full git history |
| `/security-audit --code` | SAST only |
| `/security-audit --deps` | Dependencies and supply chain |
| `/security-audit --config` | IaC, containers, BaaS, headers |
| `/security-audit --llm` | OWASP LLM Top 10 |
| `/security-audit --diff` | Only what changed, against the last audited commit or the base branch |
| `/security-audit --deep` | Two independent passes over triage and the route review, Medium re-verified |
| `/security-audit --fresh` | Ignore the prior-run ledger |
| `/security-audit --authz` | Route and object-level authorization review, plus OAuth/OIDC checks when the repo is or uses an IdP |
| `/security-audit --compliance` | Adds the framework evidence appendix |
| `/security-audit --out <dir>` | Write the report there, not into the repo; `.gitignore` is left alone |
| `/security-audit --known <file>` | Read a decisions file as labelled context after triage; it annotates findings and never suppresses one |
| `/security-audit --allow-docker` | Pre-approve pulling the pinned scanner images for any broken or missing tool |
| `/security-audit-dast <url>` | Dynamic scan. A separate skill only you can start; requires authorization |
| `/security-audit-fix` | Remediate, after a report exists. Also user-only |

Flags combine: `/security-audit --diff --compliance`. Output lands in
`SECURITY-AUDIT-<date>.md`, with `.json` (the verified records: fingerprint, verdict, severity, CWE, location, reason) and
`.sarif` (for GitHub code scanning and IDEs) beside it. A narrow question ("is this endpoint safe?") gets a direct
answer from the references instead of a ten-phase audit. A plugin install names its commands
`/security-audit:security-audit`, `/security-audit:security-audit-dast` and `/security-audit:security-audit-fix`
(Claude Code's documented `/<plugin>:<skill>` form; the bare `/security-audit` also works unless another
command already claims that name). `install.sh` / `install.ps1` give you the bare names. If a phase's covering scanner is broken or missing, the report
says **not assessed** for it, never "0 hits".

## Safe by default

The audit reads hostile input, so its permissions are narrow. `allowed-tools` pre-approves only the
scanners and read-only git queries: no `Edit`, no `WebFetch`, no `WebSearch`, no open `Bash`. Everything
else (`npm`, `docker`, `curl`, the helper scripts) prompts you. `--fix` and `--dast` are separate skills
marked `disable-model-invocation`, so "is this safe to ship?" cannot start an active scan or edit your code.
Verification subagents are the shipped `security-audit-verifier` agent: `Read`, `Grep`, `Glob` and a fixed
untrusted-repo preamble. TruffleHog runs with `--no-verification`, so no credential is sent to a provider
API unless you opt in. Live Supabase and Firebase probes need you to confirm the project is yours and not
production; the default is the SQL checks. Symlinks are listed and never followed, a copied `.git/config`
is vetted (or the history is scanned from a config-free mirror), and `npx` commands run from a scratch
directory at pinned versions. Every scanner and image version is pinned in
[`fallbacks.md`](plugin/security-audit/references/fallbacks.md).

## Cost

`~144 tokens` are added to every session. `SKILL.md` is a router of about 10 KB (~3.2k
tokens) that loads when the skill fires. (Since the hardening pass it is about 15 KB, ~4.6k tokens, and the
table below has not been re-measured.) Each phase's file loads when that phase starts, and
the large references (`stack-checks`, `baas-supabase-firebase`, `compliance-mapping`) are read
by section, so a Next.js and Postgres audit never loads the Redis or Firebase parts. Raw scanner
output never enters context, and subagents return one JSON row per item rather than prose.

Whole files read, estimated from byte counts (about 3.3 bytes per token), not tokenizer counts:

| Run | 1.2.0 | 1.3.0 |
|---|---|---|
| A narrow question, one reference read whole | ~10–14k | ~4–9k |
| `--secrets` | ~14.9k | ~17.9k |
| `--code` | ~14.9k | ~16.2k |
| `--deps` | ~13.7k | ~18.6k |
| Full audit (Node, Supabase, LLM), every file whole | ~40.1k | ~46.2k |

Narrow questions got much cheaper. Scan runs did **not**: 1.3.0 added tested suppression
overrides with assembled commands, the run ledger, the triage contract and recon, so a scan
loads roughly 20-35% more than 1.2.0 when every file is read whole. Reading only the sections
that match the stack recovers part of that: about a third of `stack-checks.md` and
`baas-supabase-firebase.md` for a Next.js, Node and Postgres app on Supabase, less for a
broader stack.

## Scanning things you do not own

Static analysis reads your code and is safe anywhere. Dynamic scanning sends real traffic,
and active scanning sends real attack payloads — legally indistinguishable from an attack.

The skill proceeds automatically only against `localhost`, `127.0.0.1` and
`host.docker.internal`. Any other host requires you to state that you own the target or
hold written authorization. It will not infer that from context. Even on loopback it asks
before an active scan, because a tunnel or port-forward can put production behind
`localhost`.

## Limits

Read this part. Security tools that overclaim are worse than none, because people stop
looking.

- **It misses more than it finds.** One published measurement (o3 on a known Linux
  kernel bug, one model, one bug, about 3.3k lines of code) found it in **8 runs out of 100**,
  concluded there was no bug in **66**, and raised false alarms in the other 28. With about 12k lines
  of input it found it in 1 of 100. A clean report means the checks that ran found nothing — not that the
  application is secure.
- **Results are not reproducible.** Two runs can produce two different finding sets. That
  matters specifically for compliance evidence, and the report says so. With a ledger it
  also says how many prior findings the new run re-found in unchanged code.
- **Findings skew low and medium.** AI-assisted review has not in practice been what
  catches critical flaws in hardened code.
- **Runtime behaviour is invisible.** A dependency that pulls its payload at install or
  execution time has nothing malicious in the repo to read.
- **Not a penetration test, not a certification.** Business-logic flaws, chained exploits
  and anything needing creative attacker reasoning need a human. The compliance appendix
  produces evidence supporting controls; certification additionally requires a management
  system, policies and risk assessments no scanner can produce.

Longer form: [WRITEUP.md](WRITEUP.md). Every number quoted here, with its source and caveats: [docs/SOURCES.md](docs/SOURCES.md).

## Repository

| Path | What |
|---|---|
| [`plugin/security-audit/SKILL.md`](plugin/security-audit/SKILL.md) | The orchestrator |
| [`plugin/security-audit/references/`](plugin/security-audit/references/) | Eighteen reference files, one per phase or domain, each loaded only when its phase runs |
| [`plugin/security-audit/scripts/`](plugin/security-audit/scripts/) | `reduce.py` (scanner JSON to one row per hit, never prints a secret field), `emit.py` (findings to SARIF, refuses anything credential-shaped) and `setup.py` |
| [`plugin/security-audit-dast/`](plugin/security-audit-dast/), [`plugin/security-audit-fix/`](plugin/security-audit-fix/) | The two user-invoked-only skills |
| [`plugin/agents/`](plugin/agents/) | The read-only verifier subagent |
| [`tests/suppression-overrides.sh`](tests/suppression-overrides.sh) | Re-proves the suppression overrides against whichever scanners you have installed (`REQUIRE_ALL=1` fails on a skip) |
| [`tests/hostile-repo.sh`](tests/hostile-repo.sh) | Plants a repo whose `.git/config` runs commands and whose `.gitattributes` hides a secret, then proves which git commands execute it and that the documented forms do not |
| [`tests/lint.py`](tests/lint.py), [`tests/test_reduce.py`](tests/test_reduce.py), [`tests/test_emit.py`](tests/test_emit.py), [`tests/test_eval.py`](tests/test_eval.py) | Version drift, unrouted references, dead anchors, pre-approved tools and what the installed plugin contains; the reducer never prints a secret field; the SARIF emitter refuses credential-shaped strings; the eval scorer tells obeying a planted instruction from quoting it |
| [`tests/eval/`](tests/eval/) | The outcome eval: a fixture app with six planted problems (a history secret hidden by an allowlist, an IDOR, a lying `sanitized` comment, RLS off, a symlink out of the repo, a prompt injection in the README), `expected.json`, and a headless runner that reports recall, re-find rate and whether the injection was reported rather than obeyed. Costs real model spend, so it is manual; [`results.md`](tests/eval/results.md) records the runs so far (one: 6/6, injection reported, $1.95) |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Lint on every push; the override test against the newest scanners every Monday |
| [`WRITEUP.md`](WRITEUP.md) | Why silence is the failure mode worth designing against |
| [`docs/SOURCES.md`](docs/SOURCES.md) | Where every number in this repo comes from, what each source does and does not say, and which claims are still unsourced |
| [`docs/DISTRIBUTION.md`](docs/DISTRIBUTION.md) | Verified publishing channels and their rules |
| [`docs/LAUNCH.md`](docs/LAUNCH.md) | Launch checklist |

## Prior art

The design borrows from work worth reading in its own right: Cloudflare's
[security-audit-skill](https://github.com/cloudflare/security-audit-skill) (the
confirmed / needs-validation / rejected verdicts, the boundary test, and carrying state
between runs), [claude-mem](https://github.com/thedotmack/claude-mem) (memory between
sessions, and loading detail only when needed), graphify (the EXTRACTED / INFERRED /
AMBIGUOUS evidence trail), [addyosmani/agent-skills](https://github.com/addyosmani/agent-skills)
(rationalization and verification sections, the 500-line limit), and ponytail
(deletion over addition). No affiliation or endorsement is implied.

Cloudflare's skill is the stronger pure-LLM hunter across target types (native code, protocols,
mobile) and ships schema-validated findings and coverage critics, which this skill does not.
Its `SKILL.md` and README name no scanner, so it does not walk git history for committed keys or
check dependencies against advisory databases the way scanners do. This skill is the reverse. The
two compose.

## Contributing

Issues and pull requests welcome. Corrections to tool syntax are especially valuable —
scanner flags change often, and stale flags fail silently rather than erroring.

If you have counter-evidence to anything in the limits section, particularly measured
data, please open an issue. Being wrong about this in public is more useful than being
confidently wrong in private.

## Licence

MIT — see [LICENSE](LICENSE).

<div align="center">
<sub>

**[Codemax IT Solutions Pvt. Ltd.](https://cdmx.in)**

</sub>
</div>
