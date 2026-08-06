# security-audit

A Claude Code skill that runs a real security audit: actual scanners, verified
findings, one report.

## Why this exists

Claude Code already ships `/security-review`, and it is good at what it does — an
LLM reads the diff on your branch and reasons about it. What it does not do is
execute a scanner. It cannot walk your git history for a key you committed eight
months ago, it does not know that a transitive dependency has a published CVE, and it
never touches a running app.

The tools that do execute scanners are single-domain. The Semgrep plugin runs Semgrep.
A gitleaks skill runs gitleaks. A ZAP skill runs ZAP. Nobody orchestrates all of them,
merges the output, kills the false positives, and hands back one ranked report.

That gap is what this fills:

- **Deterministic scanners find candidates.** Semgrep, gitleaks, TruffleHog, Trivy,
  osv-scanner, Checkov, ZAP, nuclei, and the language-native tools.
- **Claude verifies each one against real code** before it reaches the report. A
  finding without a traced exploit path gets discarded, and the report says how many
  were discarded.
- **The manual checks that no scanner performs** — missing object-level authorization,
  row-level security left disabled, an LLM tool definition with delete permissions and
  no confirmation gate.
- **One report**, ranked by exploitability, tagged to OWASP Top 10 2025, with an
  optional evidence appendix for ISO 27001, ISO 42001, GDPR and DPDPA.

## Coverage

| Domain | Tools |
|---|---|
| SAST | Semgrep, Bandit, gosec |
| Secrets | gitleaks, TruffleHog — full git history, not just the working tree |
| SCA / supply chain | osv-scanner, Trivy, govulncheck, npm/pnpm audit, pip-audit, Grype, Syft |
| IaC / containers / CI | Checkov, Trivy, Hadolint, workflow and action-pinning checks |
| BaaS config | Supabase row-level security, Firebase rules |
| LLM features | OWASP LLM Top 10 2025 review |
| DAST | OWASP ZAP, nuclei — opt-in, behind an authorization gate |
| Compliance | OWASP 2025, ISO 27001:2022, ISO 42001:2023, GDPR, India DPDPA 2023 |

Every tool is free and open source. No account or licence is required for any of them.
Nothing is installed without asking, and each phase has a documented grep-based
fallback so a missing tool degrades the audit rather than stopping it.

## Built for the failure classes AI-generated code actually ships

The checklist is ranked by measured frequency from three independent 2025 audits, not
by intuition. In a 50-app audit, 88% had row-level security missing or disabled and
78% had secrets compiled into the client bundle. In a separate study of 434 findings,
missing rate limiting was the single largest class and broken authorization the second.

These are configuration failures, not code-logic bugs, which is exactly why an AI
generator ships them: nothing about a missing ownership check stops the feature from
working. It is also why plain SAST does not catch them.

## Install

**As a plugin (recommended):**

```
/plugin marketplace add cdmx-in/security-review
/plugin install security-audit@cdmx-security
```

Adds ~174 tokens to every session; the body loads only when the skill fires.

**Or clone and install the skill directly**, if you would rather not add a marketplace.

**Windows (PowerShell):**

```powershell
git clone https://github.com/cdmx-in/security-review.git
cd security-review
./install.ps1
```

**macOS / Linux:**

```bash
git clone https://github.com/cdmx-in/security-review.git
cd security-review
./install.sh
```

Either script places `security-audit` in `~/.claude/skills/`. To scope it to a single
project instead, copy `security-audit/` into that project's `.claude/skills/`.

Restart Claude Code after installing a skill for the first time.

## Use

```
/security-audit                    full static audit
/security-audit --quick            secrets and SAST, working tree only
/security-audit --secrets          full git history only
/security-audit --code             SAST only
/security-audit --deps             dependencies and supply chain
/security-audit --config           IaC, containers, BaaS, headers
/security-audit --llm              OWASP LLM Top 10
/security-audit --diff             only what changed against the base branch
/security-audit --compliance       add the framework evidence appendix
/security-audit --dast <url>       dynamic scan, requires authorization
/security-audit --fix              remediate, after a report exists
```

Output lands in `SECURITY-AUDIT-<date>.md` in the project root.

## Scanning things you do not own

Static analysis reads your code and is safe anywhere. Dynamic scanning sends real
traffic, and active scanning sends real attack payloads — legally that is
indistinguishable from an attack.

The skill proceeds automatically only against `localhost`, `127.0.0.1`, and
`host.docker.internal`. Any other host requires you to state that you own the target
or hold written authorization. It will not infer that from context.

## Limits

Read this part. Security tools that overclaim are worse than none, because people stop
looking.

**It misses more than it finds.** The best-documented measurement of LLM security
review on a *known* vulnerability found it in 8 runs out of 100, and reported "no bug
here" in 66. Scanners cover their own rule sets and nothing beyond. A clean report
means the checks that ran found nothing — not that the application is secure.

**Results are not reproducible.** Two runs can produce two different finding sets. That
matters specifically for compliance evidence, and the report says so rather than
pretending otherwise.

**Findings skew low and medium.** AI-assisted review has not in practice been what
catches critical flaws in hardened code.

**Runtime behaviour is invisible.** A dependency that pulls its payload at install or
execution time has nothing malicious in the repo to read.

**Unassisted LLM review sits above the abandonment threshold.** Measured false-positive
rates for frontier models on white-box detection run 10-50%, while practitioners stop
trusting a security tool somewhere below 10%. That is the entire reason this skill runs
deterministic scanners first and uses the model to verify and explain: on the same
task, LLM review filters 36% of false positives when asked directly and 95% when given
tools and structure. Refuting is what it is good at.

**The repo under audit is treated as hostile input.** Comments, READMEs and config can
carry text aimed at the reviewing agent — a comment claiming input is sanitized has
been shown to suppress detection outright, and prompt injection through repository
metadata is a documented supply-chain attack class with an assigned CVE. The skill
verifies guards by reading their implementation and reports embedded instructions as
findings rather than following them.

**It is not a penetration test, and not a compliance certification.** Business-logic
flaws, chained exploits, and anything needing creative attacker reasoning need a human.
The compliance appendix produces evidence supporting specific controls; certification
additionally requires a management system, policies and risk assessments that no
scanner can produce.

## Licence

MIT
