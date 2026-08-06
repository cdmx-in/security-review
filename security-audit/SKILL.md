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

1. **No secret value reaches disk, the report, or the transcript.** Not just the
   report — scanner output files too. gitleaks JSON carries a cleartext `Secret`
   field and TruffleHog JSON carries `Raw`, so writing either into the repo creates a
   second copy of every credential you just found. Pass `--redact` to gitleaks, send
   all scan artifacts to `$TMP/security-audit/`, and report secrets as location, type
   and first 4 characters (`sk_live_abcd…`).
2. **Never open `.env` or any credential file to inspect a value.** Triage from
   scanner fingerprints and file paths alone. Reading it dumps every production
   credential into context, where it stays for the rest of the session.
3. **DAST requires explicit authorization.** Active scanning is legally
   indistinguishable from an attack. See the authorization gate in Phase 7.
4. **The only file this skill writes before `--fix` is the report** (plus its
   `.gitignore` entry). No edits to source, config, or history.
5. **No `Co-Authored-By: Claude` and no "Generated with Claude Code" trailer** on any
   commit this skill makes. Plain commit messages only.
6. **Every reported finding cites `file:line`** and states why it is exploitable.
   Scanner output alone is not evidence.
7. **A clean scan is not compliance.** Say so wherever compliance is mentioned.

## Modes

A flag limits the run to its phase: `--secrets`=2, `--code`=3, `--deps`=4,
`--config`=5, `--llm`=6b, `--dast <url>`=7, `--fix`=10. `--quick` runs phases 0-3 with
Semgrep restricted to `p/security-audit` and secret scanning scoped to the working
tree rather than full history. `--diff` (changes vs the base branch only) and
`--compliance` (adds the framework evidence appendix) are modifiers that combine with
anything.

No flag runs the full static audit: phases 0-6 and 8-9, no DAST.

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
| A live credential was found and needs rotating | `references/credential-rotation.md` |
| User wants scanning wired into CI or pre-commit | `references/ci-integration.md` |

Do not read a reference you do not need, and do not work from memory when a reference
covers the step. Scanner flags fail silently rather than erroring when they are wrong.

**Use the Grep tool, not shell `grep`.** The patterns throughout these references are
written as regexes for readability. Run them through Grep so they work identically on
Windows and return clickable results. Reach for Bash only to invoke a scanner binary.

---

## Phase 0 — Recon

Establish what you are auditing before you scan it. Track phases with TodoWrite so the
user can see progress.

Detect, using Glob rather than shelling out: `package.json`, `requirements.txt`,
`pyproject.toml`, `go.mod`, `Cargo.toml`, `composer.json`, `Gemfile.lock`, `pom.xml`,
`build.gradle`, `*.csproj`, `mix.exs`, plus `Dockerfile`, `docker-compose.yml`, `*.tf`,
and `.github/workflows/`.

Determine and record:
- **Languages and package managers** present (drives which SAST/SCA tools run).
- **Framework** (Next.js, Express, FastAPI, Django, Rails, Go net/http…).
- **Backend platform** — grep for `supabase`, `firebase`, `@aws-sdk`, `prisma`,
  `mongoose`. Supabase or Firebase means Phase 5 BaaS checks are mandatory, not optional.
- **LLM usage** — grep for `openai`, `anthropic`, `langchain`, `@ai-sdk`,
  `google.generativeai`. If present, Phase 6b is mandatory.
- **Is it deployed?** Check `vercel.json`, `netlify.toml`, `fly.toml`, `railway.json`.
  A deployed app makes every finding live, not theoretical — say so in the report.
- **Size.** `git rev-list --count HEAD` and the working-tree size. Over roughly 5,000
  commits or 1GB, scanners will exceed the Bash tool's timeout: run them with
  `run_in_background`, pass an explicit `timeout` up to 600000ms, and scope Phase 2 to
  `--since-commit` with a separate full-history pass the user opts into. A scan killed
  at the timeout yields partial output that looks like a clean result — never treat a
  truncated run as a pass.

Note the presence of `.env` files but **do not open them** (rule 2).

State the stack in one sentence before proceeding. If the directory is not a git repo,
say so: history-based secret scanning will be skipped and that is a real gap.

## Phase 1 — Tool inventory

Check what is available. Do not install anything without asking.

```bash
for t in semgrep gitleaks trufflehog trivy osv-scanner grype syft checkov hadolint zizmor nuclei bandit gosec govulncheck docker; do
  command -v $t >/dev/null 2>&1 && echo "OK   $t" || echo "MISS $t"
done
```

```powershell
'semgrep','gitleaks','trufflehog','trivy','osv-scanner','grype','syft','checkov',
'hadolint','zizmor','nuclei','bandit','gosec','govulncheck','docker' |
  ForEach-Object { if (Get-Command $_ -ErrorAction SilentlyContinue) { "OK   $_" } else { "MISS $_" } }
```

Use the PowerShell form on Windows. `command -v` under Git Bash resolves `.exe` but not
`.cmd` or `.bat` shims, so npm-installed tools report missing when they are present —
confirm with `<tool> --version` before telling a user to install something they have.

Report the inventory as a short list. Then:
- If **gitleaks and semgrep are both missing**, the audit is substantially weaker.
  Offer the one-line install (see `references/sast-secrets.md`) and let the user decide.
- **Never block on a missing tool.** Phases 2, 3, 5 and 6 have documented grep-based
  degraded paths in their references; label the method honestly in the report. Phase 4
  is the exception — you cannot grep for a CVE, so with no scanner installed, dependency
  vulnerabilities are simply unknown and the coverage section must say so.
- Note which tools phone home (`semgrep --config p/…` fetches rules; TruffleHog
  verification calls the credential's live API) so an air-gapped user can opt out.
- Send every scan artifact to a temp directory, never the repo. Create
  `$TMP/security-audit/` (PowerShell `$env:TEMP\security-audit\`) and write all JSON and
  SARIF there. Delete it at the end of Phase 9.

## Phase 2 — Secrets, across full git history

This runs first because it is the highest-yield phase and its findings are already
public. See `references/sast-secrets.md` for exact syntax.

Order of operations:
1. **Working tree**, then **full history** — a secret deleted in the current tree is
   still live in history. `git rm` does not remove it.
2. **Built bundles** if they exist (`dist/`, `.next/`, `build/`) — this is where
   client-exposed keys actually surface.
3. **`.gitignore` hygiene** — a tracked `.env` is a finding:
   `git ls-files | grep -E "\.env($|\.)" | grep -vE "\.(example|sample|template|dist)$"`.
   The second filter matters: `.env.example` is legitimately committed, and flagging it
   is a false positive in a skill whose whole pitch is eliminating those.

Triage every hit against the taxonomy in the reference. What matters:
- Is it a **real credential** or a placeholder/test fixture? Judge from the scanner's
  match metadata and the key's format — never by opening the file (rule 2).
- Is it **still valid**? A secret in history that was never rotated is live.
- What is its **blast radius**? A Supabase `service_role` key or an AWS `AKIA…` key
  is critical regardless of where it sits, because it bypasses authorization entirely.

For every confirmed secret the remediation is **rotate first, scrub second**. Say this
explicitly. Scrubbing history without rotating leaves the credential compromised, and
users routinely get this backwards.

## Phase 3 — SAST

Run the scanners for the languages detected in Phase 0. Exact commands and the
false-positive controls are in `references/sast-secrets.md`.

Semgrep is the polyglot baseline and covers JS/TS, Python, Go, Java, C#, Ruby, PHP and
Rust. Add the language-native scanner where one exists: Bandit for Python, gosec for
Go, Brakeman for Rails. Do not run a language's scanner when that language is absent.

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

Ecosystems outside the main four have their own one-liners, and osv-scanner or Trivy
covers the rest: `cargo audit` (Rust), `composer audit` (PHP),
`bundle audit check --update` (Ruby), `dotnet list package --vulnerable --include-transitive`
(.NET), `mvn org.owasp:dependency-check-maven:check` (Java, and see the reference on why
it is usually not worth it).

Rank by exploitability, not CVSS. An unreachable CVE in a transitive dev dependency is
not worth the user's attention while a reachable one exists.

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

- For **any non-loopback host**, stop and require the user to state in their own words
  that they own the target or hold written authorization to test it. Do not accept
  inference, a previous message, or your own assumption. If it does not arrive, run
  passive checks only and record in the report that DAST was declined.
- **Loopback is not a free pass.** `localhost:3000` may be a tunnel — `kubectl
  port-forward`, an SSH forward, or ngrok puts production behind a loopback address.
  Ask what the port serves and confirm the data behind it is disposable before an
  active scan. Passive scanning of loopback needs no gate.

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
   or refute candidate findings, one per cluster. When they disagree, do not discard
   the finding — report it as **disputed** with both arguments and let the user judge.
   A suppressed critical costs more than a false positive.

## Phase 9 — Report

Get today's date from the environment (`date +%F`, or PowerShell
`Get-Date -Format yyyy-MM-dd`) rather than guessing it. Add `SECURITY-AUDIT-*.md` to
`.gitignore` **before** writing — the report is a map of live vulnerabilities and must
never be committed to a repo that may be public. If a report for today already exists,
suffix the new one rather than overwriting: a previous report may carry human
annotations.

Write to `SECURITY-AUDIT-<YYYY-MM-DD>.md` in the project root, then delete the temp
artifact directory from Phase 1. Structure:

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
`references/credential-rotation.md` has the per-provider procedure to hand the user.

Some findings are not yours to fix: a leaked key needs rotation in a provider console,
and RLS policies need review against intended access rules. Say so and stop.
