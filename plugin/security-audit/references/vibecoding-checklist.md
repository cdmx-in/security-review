# Failure Classes in AI-Generated Code

## Procedure (Phase 6a)

Work through the checklist below. These are ranked by measured
frequency in audits of AI-built apps, and the top items are authorization and
configuration failures that no SAST tool reports.

The highest-value manual check: **enumerate every API route and confirm each one
authorizes the caller against the specific object it touches**, not merely that
someone is logged in. Build the route list from the codebase (Next.js `app/api`,
Express routers, FastAPI/Flask decorators, an OpenAPI spec, plus any routes an accepted graphify
graph from Phase 0 adds) so the list is complete, then check each route. Missing object-level
authorization is OWASP A01:2025, the most common serious flaw, and it is invisible to
every scanner in this skill.

**Count the units.** Record `routes: <enumerated>/<checked>` and carry it into Coverage. A route nobody checked is a
gap the report names, not a pass. Past about 15 routes, split the list into batches of about 10 and give each batch to a
fresh subagent that returns rows per `triage.md` → Subagent contract; the parent does not read the handlers itself. The separate `/security-audit-dast` skill (`references/dast-and-authz.md` section 5) turns this route list into confirmed findings. When Phase 0 found an IdP or OAuth/OIDC code, also work through `idp-auth.md`: its endpoints are routes too, and the checks that matter most there are not object-level ones.

Ordered by how often each class turned up in three public sources (2025-2026): an informal
50-app audit, a vendor study of 434 findings in 28 generated apps, and GitGuardian's secrets
telemetry. Indicative, not prevalence rates; see `docs/SOURCES.md` in the repository. Every incident cited here is documented, not hypothetical.

The pattern that matters: **almost every item is a configuration or context failure,
not a code-logic bug.** AI generators optimise for "the feature runs", and nothing
about a missing authorization check stops the feature from running. This is exactly
why SAST alone misses most of them, and why this checklist is worked manually.

## Contents
1. [Missing row-level security](#1-missing-row-level-security--critical)
2. [Secrets in client bundles](#2-secrets-in-client-bundles--critical)
3. [Missing authorization / IDOR](#3-missing-authorization--idor--high)
4. [No rate limits or resource bounds](#4-no-rate-limits-or-resource-bounds--high-on-auth-medium-elsewhere)
5. [Secrets in git history](#5-secrets-committed-to-git--high)
6. [Permissive CORS](#6-permissive-cors--medium-high)
7. [Weak JWT handling](#7-weak-or-insecurely-stored-jwt--medium-high)
8. [Debug and admin exposure](#8-debug-mode-and-exposed-admin-routes--high-when-present)
9. [SQL injection](#9-sql-injection-via-string-interpolation--medium)
10. [Prompt injection](#10-prompt-injection--high-in-any-llm-app)
11. [Hallucinated dependencies](#11-hallucinated-dependencies--medium)

---

## 1. Missing row-level security — CRITICAL

**Frequency: 44 of 50 apps in one informal audit; the same post says 70% of the Lovable apps had it completely off.**

Why it happens: Lovable, Bolt and v0 templates shipped with RLS disabled by default
until mid-2025 patches. The model generates working CRUD against the public `anon`
key and never emits `ALTER TABLE … ENABLE ROW LEVEL SECURITY`, because the app works
fine without it. Firebase equivalent: default-open rules.

Documented: the **Tea app** breach (July 2025) exposed 72,000 images including 13,000
government-ID selfies plus roughly 1.1M private messages, from an unsecured Firebase
Storage bucket. **CVE-2025-48757** (CVSS 9.3) covered RLS misconfiguration across 170+
Lovable apps; one exposed 18,697 student records to anyone holding the public key.

Phase 5 already routes this to the BaaS reference when Supabase or Firebase is present.
Do not open it from here; confirm Phase 5 ran it, because this single check outweighs
most of the rest of an audit.

## 2. Secrets in client bundles — CRITICAL

**Frequency: 39 of 50 apps in the same informal audit.**

Why it happens: the model cannot tell a publishable key from a server-only one, so it
prefixes everything with `NEXT_PUBLIC_` / `VITE_` / `PUBLIC_` to make it work in the
browser. That compiles the value into shipped JavaScript. Pasting a real key into a
prompt for context also gets it echoed back as a string literal.

Documented: **Moltbook** leaked 1.5M API tokens and 47GB of conversation history this
way. Combined with item 1, an exposed anon key plus absent RLS returns every row of
every table to anyone who opens devtools.

```bash
grep -rlEI "\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|GATSBY|NUXT_PUBLIC)_[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|SERVICE)" .   # names only, \b: INVITE_ is not VITE_
```

Only `NEXT_PUBLIC_SUPABASE_ANON_KEY` and `NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY` (and
their framework equivalents) are legitimately public. Everything else is a finding.

Scan the **built** output, not just source — that is where it becomes public:

```bash
grep -rE "(sk_live_|sk-[A-Za-z0-9]{20}|AKIA[0-9A-Z]{16}|service_role|eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9)" dist/ .next/ build/
```

A `service_role` key anywhere client-side is automatically critical: it bypasses RLS
by design, so it voids every policy the database has.

Fix: move to server-only environment variables, proxy privileged calls through a
backend route, and rotate every exposed key — they are already public.

## 3. Missing authorization / IDOR — HIGH

**Frequency: 88 findings in the pentest study, second most common class. Rises from
11% of issues in small apps to 28% in larger ones.**

Why it happens: prompts specify *what* an endpoint returns, never *who* may call it.
Generated queries key on the request parameter alone (`WHERE id = :id`) with no owner
or tenant filter. Authentication gets checked; authorization does not. The distinction
is "is someone logged in" versus "does this particular user own this particular row".

Worse, the check is sometimes inverted — `if (session) { deny }` instead of
`if (!session) { deny }`. That appeared in 24% of audited apps; one such app blocked
real users while granting anonymous access and exposed 4,538 university records.

Documented: **Base44** (Wiz, July 2025) — undocumented registration and
email-verification endpoints required only a non-secret `app_id` that was visible in
the app URL and `manifest.json`. Anyone could create a verified account on any private
app and bypass SSO entirely.

**This is OWASP A01:2025 and no scanner in this skill will find it.** Work it manually:

1. Enumerate every route. Next.js `app/api/**/route.ts`, Express `router.<verb>`,
   FastAPI/Flask decorators, an OpenAPI spec — build the complete list first.
2. For each route, find the authorization check and confirm it constrains the query to
   the caller, not just that a session exists.
3. Flag any data access filtered only by a client-supplied identifier.

```bash
grep -rEn "\.(get|post|put|patch|delete)\(|@(app|router)\.(get|post|put|delete)|@(login_required|requires_auth)" .
grep -rEn "findUnique|findFirst|\.objects\.get\(|SELECT .* WHERE id" .
```

Phase 7 covers dynamic confirmation, which is the fastest way to turn a suspicion here
into a proven finding. Note the candidate routes now and carry them into that phase.

Fix: default-deny at a middleware choke point, assert a specific permission, and scope
every object lookup to the authenticated principal at the data-access layer.

## 4. No rate limits or resource bounds — HIGH on auth, MEDIUM elsewhere

**Frequency: resource exhaustion/DoS, which includes missing rate limits, was the largest class in the 28-app study: 93 of 434 findings (21%). Missing rate limiting is one example inside it, not a separate count.**

Why it happens: limits and bounds are cross-cutting infrastructure. They never appear
in a feature prompt, so they never appear in the code.

**Auth, OTP, reset: HIGH.** Impact: credential stuffing, brute force, OTP guessing, and
SMS-pumping abuse where every request costs the operator real money.

```bash
grep -rEn "express-rate-limit|@upstash/ratelimit|slowapi|Flask-Limiter|rate.?limit" .
```

Absence of any limiter on `/login`, `/signup`, `/otp`, `/verify`, `/reset` is the
finding. Confirm dynamically by firing ~100 requests in 10 seconds at a dev instance
and checking whether any are rejected.

Fix: per-IP **and** per-account limits on every auth, OTP, reset and email-sending
route, exponential backoff, a challenge after repeated failures, and a hard per-account
cap on OTP sends. Note honestly that IP rate limiting alone does not stop
residential-proxy-distributed abuse — the per-account cap is what does.

**Every other route: MEDIUM only where a client can drive unbounded size, count or cost
into a sink; HIGH when that endpoint is also unauthenticated and costly** (each call spends
money or CPU: LLM, SMS/email, PDF or image generation, export, search). A route with no
rate limiter whose work is already bounded (capped body, clamped page size, a timeout, a
cheap handler) is not a finding. Each grep below lists candidates only. The finding is a
reachable route with no bound between the client input and the sink.

```bash
# body and upload size: express.json() defaults to 100 kb, so a raised limit is the hit; multer, formidable, UploadFile and Flask/Django uploads are uncapped unless set
grep -rEn "multer\(|formidable\(|busboy|UploadFile|request\.files|limit:\s*['\"][0-9]+\s*[mg]b" .
grep -rEn "MAX_CONTENT_LENGTH|DATA_UPLOAD_MAX|client_max_body_size|sizeLimit|fileSize" .   # none of these = no cap
# client-controlled page size: is it clamped to a server maximum? and list queries with no take/LIMIT
grep -rEn "(req\.(query|body)|request\.(args|GET|query_params)|searchParams)[^;]{0,80}\b(limit|take|per_?page|page_?size)\b|\b(limit|take|per_?page|page_?size)\b[^;]{0,80}(req\.(query|body)|request\.(args|GET|query_params)|searchParams)" .
grep -rEn "findMany\(\s*\)|\.objects\.all\(\)|\.find\(\s*\{\s*\}\s*\)|SELECT \* FROM \w+\s*[\"';]" .
# expensive work: reachable without auth? per-user quota, max_tokens or spend cap?
grep -rEn "chat\.completions|messages\.create|generateText|streamText|puppeteer|playwright|sharp\(|PIL\.Image|wkhtmltopdf|pdfkit|ffmpeg" .
# outbound calls (requests and axios have no default timeout) and DB statements
grep -rEn "requests\.(get|post|put|patch|delete)\(|httpx\.(get|post)\(|axios\.(get|post|create)\(|\bfetch\(" . | grep -vE "timeout|signal"
grep -rEn "statement_timeout|connectionTimeoutMillis|query_timeout|command_timeout" .   # none = a query can hold a worker forever
# user-controlled regex, and fan-out over client input
grep -rEn "new RegExp\(|re\.(compile|search|match|fullmatch|findall)\(" .   # is the pattern built from request input?
grep -rEn "Promise\.all\(|asyncio\.gather\(|for\s*\(.*\bof\s+(req|body)|for \w+ in (request|data|payload)" .   # array, count or depth from the client, no max
```

Evidence a verifier needs: the handler `file:line`, proof the route is mounted and
reachable (router registration, and whether auth middleware precedes it), and that
nothing bounds the path (no limiter, size cap, `take`, timeout or quota between input and
sink, and none in a proxy or gateway config in the repo). A grep hit alone is a candidate.
A limit that may live outside the repo (CDN, API gateway) is "not visible in repo", not a
finding and not a pass.

Fix: cap body and upload size at the framework or proxy; clamp `limit` to a server
maximum and paginate every list; per-user quotas plus `max_tokens` or a spend cap on LLM
and other costly routes; a timeout on every outbound call and DB statement; avoid
user-supplied regex, or escape it or use RE2; a hard maximum on client-supplied arrays and
counts; queue expensive jobs.

## 5. Secrets committed to git — HIGH

**Frequency: 12.8M new secrets in public GitHub commits in one year, up 28%.
AI-service credential leaks up 81%.**

Why it happens: agents write `.env` files containing real values and do not reliably
add them to `.gitignore`; `git add .` sweeps them in. Because git is append-only,
deleting the file later changes nothing.

Phase 2 covers detection, triage and the rotate-then-scrub order.

## 6. Permissive CORS — MEDIUM-HIGH

Configuration and header issues were roughly 40% of findings in one 15-app breakdown.

Why it happens: the model hits a CORS error while making the feature work and reaches
for the fastest fix — `Access-Control-Allow-Origin: *`, bare `cors()`, or reflecting
the request `Origin` header back unconditionally. Often combined with
`Allow-Credentials: true`, which is spec-invalid but still partially honoured.

```bash
grep -rEn "Access-Control-Allow-Origin.*\*|origin:\s*true|cors\(\)" .
```

Flag any code that echoes `req.headers.origin` into the response without an allowlist
check. Confirm live:

```bash
curl -H "Origin: https://evil.example" -I https://target/api/endpoint
```

Reflected origin plus `Allow-Credentials: true` is critical — any site the victim
visits can read authenticated responses.

Fix: explicit origin allowlist, never reflect arbitrary origins, and set
`Allow-Credentials: true` only alongside a specific non-wildcard origin.

## 7. Weak or insecurely stored JWT — MEDIUM-HIGH

Why it happens: generated auth code decodes tokens without verifying the signature,
omits an algorithm allowlist, skips `exp`/`aud` validation, uses a hardcoded secret,
and stores the token in `localStorage` where any XSS can read it.

```bash
grep -rEn "verify_signature\"?\s*:\s*(false|False)|verify\s*=\s*False|algorithms\s*=\s*\[?\s*['\"]?none" .
grep -rn "localStorage.setItem.*[Tt]oken\|localStorage.*jwt" .
grep -rEn "jwt\.(decode|verify)\(" .
```

A `decode`/`verify` call with no explicit `algorithms=` allowlist lets the token's own
header choose the algorithm. That enables both `alg: none` and RS256-to-HS256
confusion, where the public key is used as an HMAC secret. Also flag signing secrets
that are short, literal, or obviously placeholder (`secret`, `changeme`).

Fix: always verify, pin an explicit algorithm allowlist, validate `exp`/`nbf`/`iss`/
`aud`, use a 256-bit random secret from the environment, and store session tokens in
`httpOnly` `Secure` `SameSite` cookies rather than `localStorage`.

## 8. Debug mode and exposed admin routes — HIGH when present

Six critical debug-mode-to-RCE findings appeared in the pentest study.

Why it happens: scaffolds ship with `DEBUG=True`, verbose error pages, and `/admin`,
`/debug`, `/seed` or test routes left mounted. In several frameworks debug mode
exposes an interactive console, which is remote code execution.

```bash
grep -rniE "debug\s*=\s*true|FLASK_DEBUG|app\.run\(.*debug\s*=\s*True|NODE_ENV.*development" .
grep -rEn "/(admin|debug|__debug__|actuator|seed|test)" --include="*.ts" --include="*.py" --include="*.js" .
```

Also check GraphQL introspection, which should be off in production.

Fix: enforce `DEBUG=False` through the environment rather than a code default, remove
or authenticate admin and seed routes, and return generic error pages.

## 9. SQL injection via string interpolation — MEDIUM

Declining, because newer frameworks default to parameterised queries, but hand-rolled
raw SQL still appears whenever the model steps outside the ORM.

```bash
grep -rEn "(execute|query|raw)\(.*(f\"|f'|\$\{|\+\s*req\.|%\s*\(|\.format\()" .
```

Semgrep's taint rules cover this better — use `p/sql-injection` when available.

Related sinks worth the same treatment when they touch user input: `eval()`, `exec()`,
`new Function()`, `pickle.loads`, and `yaml.load` without `SafeLoader`.

Fix: parameterised statements or ORM query builders, with no exceptions.

## 10. Prompt injection — HIGH in any LLM app

OWASP LLM01:2025, the top LLM risk. Vibe-coded apps are usually AI apps, which makes
this near-universal in this population. Phase 6b gives it full treatment.

Documented: GitHub Copilot **CVE-2025-53773** (CVSS 9.6), indirect prompt injection
leading to remote code execution. **PocketOS** — an over-privileged agent dropped the
production database, causing a 30-hour outage. Agents holding destructive permissions
with no confirmation gate appeared in 16% of audited apps.

## 11. Hallucinated dependencies — MEDIUM

In one study 19.7% of the packages AI-generated code recommended did not exist, and 43% of the
hallucinated names repeated in all ten re-runs of the same prompt, consistently enough for attackers to pre-register them. Phase 4
covers detection.

---

## Working this checklist

Do not paste the whole list into the report. Check each item, then report only what
you confirmed, with the file and line. Items 1-4 are where the real risk concentrates;
if time is short, do those four properly rather than all eleven superficially.

State which items you checked and found clean. "Verified: RLS enabled on all 14 tables"
is worth as much to the user as a finding, and it is what makes the report trustworthy.
