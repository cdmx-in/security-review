---
name: security-audit
description: Runs a full security audit of a codebase using real scanners (Semgrep, gitleaks, TruffleHog, Trivy, osv-scanner, Checkov, ZAP, nuclei) plus targeted review of the failure classes AI-generated code actually ships. Covers SAST, secret scanning across full git history, SCA and supply chain, IaC and cloud config, Supabase/Firebase row-level security, LLM/prompt-injection risks, and optional DAST against a locally running app. Produces one severity-ranked report tagged to OWASP Top 10 2025 with an evidence appendix for ISO 27001, ISO 42001, GDPR and India DPDPA. Use when the user asks for a security review, security audit, vulnerability scan, penetration test review, secret scan, dependency or CVE check, OWASP review, compliance evidence, or asks whether an app is safe to ship or launch.
allowed-tools: Read, Grep, Glob, Bash, Write, Edit, Agent, WebSearch, WebFetch, TodoWrite
license: MIT
metadata:
  version: "1.0.0"
  author: cdmx-in
---

# Security Audit

Scanners find, you verify, the report explains. Deterministic tools produce candidate
findings; you confirm each one against real code before it reaches the user. A finding
you have not traced to a specific line is a hypothesis, not a finding.

## Non-negotiable rules

1. **Never print a live secret value.** Report the location, type, and first 4
   characters only (`sk_live_abcd…`). The report is a file that gets shared.
2. **DAST requires explicit authorization.** Active scanning is legally
   indistinguishable from an attack. See the authorization gate in Phase 7.
3. **Read-only by default.** Phases 0-9 change nothing. Only `--fix` edits files,
   and only after the user has seen the report.
4. **No `Co-Authored-By: Claude` and no "Generated with Claude Code" trailer** on any
   commit this skill makes. Plain commit messages only.
5. **Every reported finding cites `file:line`** and states why it is exploitable.
   Scanner output alone is not evidence.
6. **A clean scan is not compliance.** Say so wherever compliance is mentioned.

## Modes

| Invocation | Scope |
|---|---|
| `/security-audit` | Phases 0-6, 8-9 (everything static; no DAST) |
| `/security-audit --quick` | Phases 0-2, 8-9 (secrets + critical SAST only, ~2 min) |
| `/security-audit --secrets` | Phase 2 only, full git history |
| `/security-audit --deps` | Phase 4 only (SCA, supply chain, SBOM) |
| `/security-audit --code` | Phase 3 only (SAST) |
| `/security-audit --config` | Phase 5 only (IaC, containers, BaaS, headers) |
| `/security-audit --llm` | Phase 6b only (OWASP LLM Top 10) |
| `/security-audit --dast <url>` | Phase 7, needs authorization gate |
| `/security-audit --diff` | Constrain every phase to changes vs the base branch |
| `/security-audit --compliance` | Report with the full framework evidence appendix |
| `/security-audit --fix` | Phase 10, after a report exists |

Combine freely: `/security-audit --diff --compliance`. Default when no flag is given
is the full static audit.

## Section index — read a reference only when its phase runs

| When | Read |
|---|---|
| Phase 2 secrets, Phase 3 SAST | `references/sast-secrets.md` |
| Phase 4 dependencies and supply chain | `references/sca-supply-chain.md` |
| Phase 5 IaC, containers, CI workflows, headers | `references/iac-cloud-config.md` |
| Phase 5 Supabase or Firebase detected | `references/baas-supabase-firebase.md` |
| Phase 6a manual review of AI-code failure classes | `references/vibecoding-checklist.md` |
| Phase 6b app calls an LLM API | `references/llm-app-security.md` |
| Phase 7 DAST, or probing authorization/IDOR | `references/dast-and-authz.md` |
| Phase 9 compliance appendix requested | `references/compliance-mapping.md` |
| User wants scanning wired into CI or pre-commit | `references/ci-integration.md` |

Do not read a reference you do not need. Do not work from memory when a
reference covers the step — tool syntax changed recently and stale flags fail silently.

---

## Phase 0 — Recon

Establish what you are auditing before you scan it. Write findings to a scratch
todo list so the user can see progress.

```bash
git rev-parse --is-inside-work-tree 2>/dev/null && git log --oneline -1
ls package.json requirements.txt pyproject.toml go.mod Cargo.toml composer.json pom.xml 2>/dev/null
ls Dockerfile docker-compose.yml *.tf .github/workflows 2>/dev/null
ls .env .env.local .env.production 2>/dev/null
```

Determine and record:
- **Languages and package managers** present (drives which SAST/SCA tools run).
- **Framework** (Next.js, Express, FastAPI, Django, Rails, Go net/http…).
- **Backend platform** — grep for `supabase`, `firebase`, `@aws-sdk`, `prisma`,
  `mongoose`. Supabase or Firebase means Phase 5 BaaS checks are mandatory, not optional.
- **LLM usage** — grep for `openai`, `anthropic`, `langchain`, `@ai-sdk`,
  `google.generativeai`. If present, Phase 6b is mandatory.
- **Is it deployed?** Check `vercel.json`, `netlify.toml`, `fly.toml`, `railway.json`.
  A deployed app makes every finding live, not theoretical — say so in the report.
- **Repo age and commit count** — `git rev-list --count HEAD`. Full-history secret
  scanning cost scales with this.

State the stack in one sentence before proceeding. If the directory is not a git
repo, say so: history-based secret scanning will be skipped and that is a real gap.

## Phase 1 — Tool inventory

Check what is available. Do not install anything without asking.

```bash
for t in semgrep gitleaks trufflehog trivy osv-scanner grype syft checkov hadolint nuclei bandit gosec govulncheck docker; do
  command -v $t >/dev/null 2>&1 && echo "OK   $t" || echo "MISS $t"
done
```

On Windows PowerShell use `Get-Command <tool> -ErrorAction SilentlyContinue`.

Report the inventory as a short list. Then:
- If **gitleaks and semgrep are both missing**, the audit is substantially weaker.
  Offer the one-line install (see `references/sast-secrets.md`) and let the user decide.
- **Never block on a missing tool.** Every phase has a documented degraded path using
  Grep against the patterns in the references. A grep-based finding is still a finding;
  label the method honestly in the report.
- Note which tools phone home (`semgrep --config p/…` fetches rules; TruffleHog
  verification calls the credential's live API) so an air-gapped user can opt out.

## Phase 2 — Secrets, across full git history

This runs first because it is the highest-yield phase and its findings are already
public. See `references/sast-secrets.md` for exact syntax.

Order of operations:
1. **Working tree**, then **full history** — a secret deleted in the current tree is
   still live in history. `git rm` does not remove it.
2. **Built bundles** if they exist (`dist/`, `.next/`, `build/`) — this is where
   client-exposed keys actually surface.
3. **`.gitignore` hygiene** — `git ls-files | grep -E "\.env($|\.)"` must return nothing.

Triage every hit against the taxonomy in the reference. What matters:
- Is it a **real credential** or a placeholder/test fixture? Check the value shape.
- Is it **still valid**? A secret in history that was never rotated is live.
- What is its **blast radius**? A Supabase `service_role` key or an AWS `AKIA…` key
  is critical regardless of where it sits, because it bypasses authorization entirely.

For every confirmed secret the remediation is **rotate first, scrub second**. Say this
explicitly. Scrubbing history without rotating leaves the credential compromised, and
users routinely get this backwards.

## Phase 3 — SAST

Run the scanners for the languages detected in Phase 0. Exact commands and the
false-positive controls are in `references/sast-secrets.md`.

Semgrep is the polyglot baseline. Bandit (Python), gosec (Go) add depth. Do not run
a language's scanner when that language is absent.

**Triage is the work here.** Scanner output is a candidate list. For each candidate,
open the file and answer:
- Does user-controlled input actually reach this sink? Trace it.
- Is there a guard the scanner could not see (middleware, a framework default,
  a validation layer upstream)?
- Is the file reachable in production, or is it a test, fixture, script, or example?

Discard what you cannot substantiate and say how many you discarded. A report of 8
verified findings beats 200 unverified ones, and the user will trust it.

## Phase 4 — Dependencies and supply chain

See `references/sca-supply-chain.md`. Run the scanners matching the lockfiles found.

Beyond CVE counts, check the things that actually bite AI-generated projects:
- **Hallucinated packages** — a dependency that does not exist upstream, or was
  published days before it appeared here. Nearly 20% of AI-generated samples reference
  a non-existent package, and attackers pre-register the common ones.
- **Lockfile present and committed.** Without one, "it worked yesterday" is luck.
- **Reachability.** For Go, `govulncheck` proves whether vulnerable code is called.
  Prefer it over raw CVE lists — it removes most of the noise.

Rank by exploitability, not CVSS. A critical CVE in an unreachable transitive dev
dependency outranks nothing.

## Phase 5 — Configuration

Configuration is where AI-generated apps actually fail. Code-level SAST does not see
any of it. Run every sub-check that applies:

- **IaC, containers, CI workflows, security headers, TLS** →
  `references/iac-cloud-config.md`
- **Supabase or Firebase** → `references/baas-supabase-firebase.md`. If the app uses
  either, the row-level-security audit is the single highest-value check in this
  entire skill. Do not skip it and do not accept "RLS is probably on" — verify it.
- **CORS, debug flags, exposed admin routes, error verbosity** — patterns in
  `references/vibecoding-checklist.md`.

## Phase 6 — Review that scanners cannot do

### 6a. AI-generated code failure classes

Work through `references/vibecoding-checklist.md`. These are ranked by measured
frequency in audits of AI-built apps, and the top items are authorization and
configuration failures that no SAST tool reports.

The highest-value manual check: **enumerate every API route and confirm each one
authorizes the caller against the specific object it touches**, not merely that
someone is logged in. Build the route list from the codebase (Next.js `app/api`,
Express routers, FastAPI/Flask decorators, an OpenAPI spec) so the list is complete,
then check each route. Missing object-level authorization is OWASP A01:2025, the
most common serious flaw, and it is invisible to every scanner in this skill.

### 6b. LLM-integrated features

Only if Phase 0 found an LLM SDK. Read `references/llm-app-security.md` and work the
OWASP LLM Top 10 2025: untrusted input reaching the system prompt, model output
rendered without sanitization, tool definitions with destructive scope and no
human gate, missing token and cost caps, system prompt shipped to the client.

## Phase 7 — DAST (opt-in, gated)

**Authorization gate — do not skip.** Before any request leaves the machine:

- If the target is `localhost`, `127.0.0.1`, or `host.docker.internal`, proceed.
- For **any other host**, stop and require the user to state in their own words that
  they own the target or hold written authorization to test it. Do not accept
  inference, a previous message, or your own assumption. If it does not arrive,
  run passive checks only and record in the report that DAST was declined.

Then read `references/dast-and-authz.md`. Default to **passive** scanning (ZAP
baseline, nuclei with intrusive templates excluded). Active scanning sends real
attack payloads, mutates data, and can trigger emails or exhaust rate limits — run it
only on disposable data with explicit consent, never against production.

The authorization and IDOR probing methodology in that reference is what turns
Phase 6a's route list into confirmed findings. It is the highest-value part of DAST.

## Phase 8 — Triage and verification

Before writing anything, consolidate.

1. **Deduplicate.** The same missing check often appears as a Semgrep hit, a Trivy
   misconfiguration, and a manual finding. Merge into one entry.
2. **Verify each survivor** — open the file, read the surrounding code, confirm the
   vulnerability is real and reachable. Discard what you cannot stand behind.
3. **Severity by exploitability**, not by scanner label:
   - **Critical** — exploitable now by an unauthenticated remote attacker, or a live
     credential is already public. Data loss or full account takeover.
   - **High** — exploitable by any authenticated user, or reachable with a
     prerequisite that is easy to obtain.
   - **Medium** — needs an unlikely precondition, or the impact is limited.
   - **Low** — hardening and defence in depth.
   Downgrade anything you could not prove reachable, and say why.
4. **For heavy audits, verify in parallel.** Spawn subagents to independently confirm
   or refute the candidate findings, one per cluster, and prefer the refutation when
   they disagree. A false positive in a security report costs the user's trust in
   every other line of it.

## Phase 9 — Report

Write to `SECURITY-AUDIT-<YYYY-MM-DD>.md` in the project root. Structure:

```markdown
# Security Audit — <project>
<date> · commit <sha> · <scanners actually run>

## Verdict
<2-3 sentences: is this safe to ship, and if not, what is the one thing to fix first>

## Findings
### [CRITICAL] <title>
**Where:** path/to/file.ts:42
**OWASP:** A01:2025 Broken Access Control
**What:** <the flaw, in plain language>
**Why it matters:** <concrete exploit path and what an attacker gets>
**Fix:** <specific change, with a code snippet where useful>
**Verified by:** <scanner name, or manual review>

## Not findings
<candidates investigated and dismissed, with the reason — this is what makes
the rest of the report credible>

## Coverage
<what ran, what did not, and what is therefore unknown — never imply a clean
scan means no vulnerabilities>
```

With `--compliance`, append the evidence appendix from
`references/compliance-mapping.md`, mapping each finding to OWASP Top 10 2025,
ISO 27001:2022 Annex A controls, ISO 42001:2023 (if AI features exist), GDPR
articles, and DPDPA 2023 sections. Lead that appendix with the caveat: this is
evidence supporting controls, not a compliance certification.

Add `SECURITY-AUDIT-*.md` to `.gitignore` if findings are unremediated — the report
is a map of live vulnerabilities and does not belong in a public repo.

## Phase 10 — Fix (`--fix`, only after a report exists)

Fix in severity order, one finding per commit. For each:
1. State the finding and the intended change before editing.
2. Make the smallest change that closes the vulnerability at its root. If several
   routes share a missing check, fix the shared middleware, not each caller.
3. Verify — re-run the specific scanner that found it, or write one focused test.
4. Commit with a plain message: `fix(security): enforce owner check on /api/orders/:id`.
   **No co-author trailer, no generated-with line.**

Never auto-rotate a credential or rewrite git history without explicit confirmation
for that specific action — both are irreversible and affect every clone of the repo.

Some findings are not yours to fix: a leaked key needs rotation in a provider console,
and RLS policies need review against intended access rules. Say so and stop.
