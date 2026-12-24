# Report format

## Procedure (Phase 9)

Get today's date from the environment (`date +%F`, or PowerShell
`Get-Date -Format yyyy-MM-dd`) rather than guessing it. **Where it goes:** the project root
by default, or `--out <dir>` when given. In the project root, add `/SECURITY-AUDIT-????-??-??*` (anchored and dated: on a case-insensitive filesystem a bare `SECURITY-AUDIT-*.md` also ignores a file named `security-audit-verifier.md`) to
`.gitignore` **before** writing — the report is a map of live vulnerabilities and must
never be committed to a repo that may be public. With `--out <dir>`, resolve the directory
(`realpath`); outside the repo root, leave `.gitignore` alone (on a shared or dirty tree an
unrequested edit is the wrong side effect); inside it, add the entry unless
`git -c core.fsmonitor=false check-ignore -q <dir>/x` already succeeds. Create the directory with `umask 077`.
If a report for today already exists, suffix the new one rather than overwriting: a
previous report may carry human annotations.

In this order:

1. Diff this run's verified findings against the ledger (`references/ledger.md`) and
   write the report from them.
2. Write the machine-readable copy beside it (below).
3. Write the ledger. It lives outside the repo; a directory that is not a git repo has
   none.
4. Delete `$TMP/security-audit/`.
5. Reply in chat with a pointer to the report, not a copy of it.

Every report carries the Limitations section. `--compliance` appends the evidence
appendix.

Read at the start of Phase 9. Write `SECURITY-AUDIT-<YYYY-MM-DD>.md` in the project
root (or the `--out` directory), from the verified records of Phase 8 and the ledger delta
(`references/ledger.md`), so the prose cannot drift from the data.

## Contents
- [Machine-readable output](#machine-readable-output)
- [Template](#template)
- [Limitations: standing text](#limitations-standing-text)
- [OWASP Top 10:2025 coverage](#owasp-top-102025-coverage)
- [Compliance appendix (`--compliance`)](#compliance-appendix---compliance)
- [The reply in chat](#the-reply-in-chat)
- [Verification](#verification)

## Machine-readable output

Beside the markdown, write `SECURITY-AUDIT-<date>.json` (the records the report was written from) and
`SECURITY-AUDIT-<date>.sarif` (what GitHub code scanning, IDEs and CI gates read). One array, one object
per finding or needs-validation item, from the same verified records as the prose:

```json
{"fp":"A01|src/api/orders.js|GET /api/orders/:id","title":"Order read has no owner check","v":"confirmed",
 "sev":"High","at":"src/api/orders.js:42","cwe":"CWE-639","owasp":"A01:2025","why":"any logged-in user reads any order by id"}
```

`v` is `confirmed`, `ambiguous` (`sev` provisional) or `needs_validation` (no `sev`). `at` is repo-relative
`path:line`, never absolute. `cwe` and `owasp` are optional but wanted: SARIF groups results by CWE, falling
back to the OWASP class in `fp`. Then
`python -I "${CLAUDE_SKILL_DIR}/scripts/emit.py" SECURITY-AUDIT-<date>.json SECURITY-AUDIT-<date>.sarif`.
It refuses, writes nothing and exits 2 on a malformed record, an absolute or `..` path, or any string
shaped like a credential (rule 1): fix the record, never the check. Rejected candidates are not
emitted, same as the ledger. Both files go wherever the report goes (`--out` included) and are covered by
the same `.gitignore` entry.

## Template

```markdown
# Security Audit — <project>
<date> · commit <sha> · <scanners actually run> · <quick | standard | deep>

## Verdict
<2-3 sentences: is this safe to ship, and if not, what is the one thing to fix first>

## Since last run
<only when a ledger existed: last run's date and commit, then
N new · N fixed · N still open · N regressed · N not re-found>

| # | Severity | Title | Where | Evidence |
|---|---|---|---|---|
<one row per finding: the index a reader scans before opening any detail>

## Findings
### [CRITICAL] <title>
**Where:** path/to/file.ts:42
**OWASP:** A01:2025 Broken Access Control
**Boundary:** <who is lower-trust, what they control, which control should stop them>
**What:** <the flaw, in plain language>
**Why it matters:** <concrete exploit path and what an attacker gets>
**Fix:** <specific change, with a code snippet where useful>
**Evidence:** EXTRACTED | INFERRED | AMBIGUOUS — <scanner, manual review, or who disagreed>
**Repo says:** <only with `--known`: `decided (<file>): <its reason>`. An annotation, never a reason to lower the severity>

## Needs validation
### <title>
**Where:** path/to/file.ts:42
**Unknown:** <the one fact the repo cannot answer, and who can check it>

## Hardening notes
<defence in depth with no reachable boundary violation; one line each, no severity>

## Not findings
<candidates investigated and dismissed, with the reason — this is what makes the rest
of the report credible>

## Coverage
<what ran, what did not, and what is therefore unknown; the ten OWASP Top 10:2025 categories, each with its state for this run>

## Limitations
<the standing text below, always included>
```

**Evidence** uses graphify's vocabulary so the trail reads the same across tools:

- **EXTRACTED**: a scanner reported it and you traced it in source.
- **INFERRED**: you found it by reading, with no scanner hit. The highest
  false-positive risk, since models originate worse than they refute. Say so.
- **AMBIGUOUS**: verifiers disagreed. Give both arguments, and mark the severity provisional.

**Coverage must state:** the three-state tool inventory with each BROKEN tool's error;
every phase the coverage gate marked **not assessed** (SKILL.md), in those words and never as
"0 hits" or "clean", with the reason (no history-capable secret scanner OK, Docker not
approved, and so on); the method where a phase degraded to grep; the in-repo suppression
tally (files, inline markers, tools neutralised, markers read by hand); semgrep errors
closed versus open; the uncommitted pass (files scanned, ignored files seen by name);
symlinks found and whether `.git/config` was vetted or mirrored; whether TruffleHog verification
ran; units checked of enumerated (`routes 38/41`) with the unchecked ones named; when Phase 6b ran,
`llm flows: <checked>/<enumerated>` with the unchecked ones named, and the `llm test cases:` line with the
applicable IDs (`llm-test-cases.md` → Reporting; a static verdict is not a passed test); IdP checks run
or skipped (`--quick`); scoped-out paths; live probes and DAST declined or not run; `--known`
entries not re-observed; the state of each OWASP Top 10:2025 category for this run (table below); and the previous run's `gaps` if they still apply. Never imply a
clean scan means no vulnerabilities.

## Limitations: standing text

Not a disclaimer at the bottom; a section the user reads, because the numbers are not
intuitive.

- **This misses more than it finds.** One published measurement of LLM review on a
  known vulnerability (o3, a single kernel bug, about 3.3k lines of code) found it in 8 runs out of 100,
  concluded there was no bug in 66 and raised false alarms in 28.
  Scanners cover their own rule sets and nothing beyond. A clean report means the
  checks that ran found nothing; it is not evidence the application is secure, and it
  must never be summarised as one.
- **Findings skew low and medium.** AI-assisted review has not, in practice, been what
  catches critical flaws in hardened code. Do not imply otherwise.
- **Results are not reproducible.** Two runs can produce two different finding sets, and
  an auditor will ask whether the evidence is repeatable. With a ledger, replace this
  with the measurement: "re-found X of Y prior findings in unchanged code". Without
  one, say a single run is a sample and that repeated runs find more.
- **Runtime behaviour is invisible.** A dependency that fetches its payload at install
  or execution time contains nothing malicious to read. Static review cannot see it.
- **This is not a penetration test.** Business-logic flaws, chained exploits, and
  anything needing creative attacker reasoning need a human.

## OWASP Top 10:2025 coverage

What this skill targets, per category. `checked`: a scanner rule set or a worked checklist item targets it.
`partly`: only some sub-cases, only some stacks, or only manual review. `not checked`: nothing in the skill targets it.
Phase numbers are SKILL.md's; paths are under `references/`.

| Category | Where this skill checks it (phase · reference → section) | Strength |
|---|---|---|
| A01:2025 Broken Access Control | 5 `baas-supabase-firebase.md` → Supabase: SQL audit queries, Firebase: default-open rule patterns · 6a `vibecoding-checklist.md` → Missing row-level security, Missing authorization / IDOR (routes counted) · 5 `stack-checks.md` → React, Next.js (SSRF: Next.js only) · 6a `idp-auth.md` → check 11 (SSRF) · 6b `llm-app-security.md` → LLM06 (SSRF), Tool-call risks, PII and sensitive information leakage | checked |
| A02:2025 Security Misconfiguration | 5 `iac-cloud-config.md` → IaC scanning, Containers and Dockerfiles, Security headers, cookies, TLS · 5 `stack-checks.md` → PostgreSQL, Redis, Next.js · 5 Trivy misconfig (`preflight.md` → Real-scan commands) · 6a `vibecoding-checklist.md` → Permissive CORS, Debug mode and exposed admin routes | checked |
| A03:2025 Software Supply Chain Failures | 4 `sca-supply-chain.md` (osv-scanner, Trivy, Hallucinated packages, Lockfile and registry integrity) · 5 `iac-cloud-config.md` → CI/CD workflow security, GitHub Actions hardening practices | checked |
| A04:2025 Cryptographic Failures | 2 `secrets.md` · 5 `iac-cloud-config.md` → Security headers, cookies, TLS · 5 `stack-checks.md` → PostgreSQL (TLS), Go (G402, G404) · 6a `vibecoding-checklist.md` → Weak or insecurely stored JWT, Passwords, fail-open checks and logged secrets (password storage). Missing: encryption at rest, algorithm choice beyond what the SAST rule sets happen to flag | partly |
| A05:2025 Injection | 3 `sast.md` → SAST — Semgrep, Bandit, gosec (no cross-file taint: What Semgrep Community Edition actually does) · 6a `vibecoding-checklist.md` → SQL injection via string interpolation · 5 `stack-checks.md` → React, Go, Node.js and Express · 6b `llm-app-security.md` → LLM01, LLM05 | checked |
| A06:2025 Insecure Design | 5 `stack-checks.md` → Two architectural findings (middleware-only authz, `path.join` as sandbox) · 6a `vibecoding-checklist.md` → No rate limits or resource bounds · 6b `llm-app-security.md` → Agent and tool-calling checklist, Tool-call risks (agent apps only), Guardrails in and out (LLM apps only). Missing: threat model, business-logic and abuse-case review (Limitations: needs a human) | partly |
| A07:2025 Authentication Failures | 6a `idp-auth.md` (only when an IdP, OAuth/OIDC server or token-handling client is detected) · 6a `vibecoding-checklist.md` → No rate limits or resource bounds (auth, OTP, reset), Weak or insecurely stored JWT · 5 `stack-checks.md` → Node.js and Express · 5 `baas-supabase-firebase.md` → Supabase: auth config | checked |
| A08:2025 Software or Data Integrity Failures | 6a `vibecoding-checklist.md` → SQL injection via string interpolation (pickle, yaml, eval sinks), Coding-agent config that grants broad rights, Poisoned agent instruction files · 3 `sast.md` → Degraded path · 5 `stack-checks.md` → Run these first (React2Shell deserialization) · 4 `sca-supply-chain.md` → Lockfile and registry integrity · 5 `iac-cloud-config.md` → CI/CD workflow security | checked |
| A09:2025 Security Logging and Alerting Failures | 6b `llm-app-security.md` → Agent and tool-calling checklist (log every tool call; agent apps only), PII and sensitive information leakage (prompts and completions in logs and traces; LLM apps only) · 6a `vibecoding-checklist.md` → Passwords, fail-open checks and logged secrets (secrets in logs). Missing: auth and admin event logging, PII in logs outside LLM paths, alerting | partly |
| A10:2025 Mishandling of Exceptional Conditions | 3 `sast.md` → Noisy rule families (gosec G104 unhandled error, Bandit B101 assert) · 6a `vibecoding-checklist.md` → Debug mode and exposed admin routes (verbose error pages), Passwords, fail-open checks and logged secrets (fail-open auth) · 6b `llm-app-security.md` → Guardrails in and out (fail-open guardrails; LLM apps only). Missing: swallowed exceptions outside auth checks and guardrails | partly |

- The Coverage section lists all ten categories with their state for this run, one row each.
- A category whose covering phase did not run is `not assessed`, never `checked`: a flag-limited run (`--quick`, `--secrets`, `--deps`, `--code`, `--config`, `--llm`, `--authz`), a phase the coverage gate marked not assessed, or a conditional item that did not apply (no LLM usage, no IdP found). A category the table marks `not checked` stays `not checked`.
- A category covered by several phases, of which only some ran (A04 on a `--secrets` run: phase 2 ran, the TLS and JWT checks did not), is `partly` at most, never `checked`.
- `checked` means the checks ran, not that the category has no findings, and never "compliant" (`compliance-mapping.md`).

## Compliance appendix (`--compliance`)

Follow `compliance-mapping.md` → Writing the appendix, and state in it that results are
not reproducible.

## The reply in chat

The report is the deliverable; the reply points to it. Give six lines at most: the
verdict in one sentence, counts per severity, the one thing to fix first, the
since-last-run line, anything BROKEN or skipped, and the report path. Do not paste the
report or restate its findings.

## Verification

Before the final reply, each box needs evidence, not recollection:

- [ ] Every tool in the inventory is OK, BROKEN (with its error) or MISS; none unlabelled
- [ ] Every scan used the suppression overrides, and the tally is in Coverage
- [ ] Every Critical and High has an independent verifier's verdict, or is marked AMBIGUOUS
- [ ] Every confirmed finding cites `file:line` and its exploit path; hardening has no severity
- [ ] The report and ledger contain no key-shaped strings (Grep `A[KS]IA[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z_]{36}|github_pat_[0-9A-Za-z_]{22}|\bsk-(?:ant|proj)-[0-9A-Za-z_-]{20}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20}|xox[abprs]-[0-9A-Za-z-]{10}|AIza[0-9A-Za-z_-]{35}|glpat-[0-9A-Za-z_-]{20}|npm_[0-9A-Za-z]{36}|-----BEGIN [A-Z ]*PRIVATE KEY`; the 4-character prefixes the report is allowed to show must not match)
- [ ] In the project root: `git -c core.fsmonitor=false check-ignore SECURITY-AUDIT-<date>.md` succeeds. With `--out` outside the repo: `git -c core.fsmonitor=false status --short` shows this run changed nothing. Either way `$TMP/security-audit/` is gone
- [ ] `emit.py` exited 0 and its result count equals the findings plus needs-validation items in the report
- [ ] No phase reads "0 hits" or "clean" where the coverage gate says not assessed
- [ ] The ledger sits outside the repo; Coverage says what did not run; Limitations is present
