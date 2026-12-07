# Phase 2 — Secrets, across full git history

Verified tool syntax. Flags changed recently in gitleaks; most blog posts online are stale.

Run the assembled commands in `preflight.md` → Real-scan commands (override, `--redact`, output to `$SA`, history from `$SRC`). The syntax below is for options and exit codes.

## Contents
- [Secret scanning — gitleaks](#secret-scanning--gitleaks)
- [Secret scanning — TruffleHog](#secret-scanning--trufflehog)
- [What the secret scanners actually score](#what-the-secret-scanners-actually-score)
- [Secret triage](#secret-triage)
- [Remediation: rotate then scrub](#remediation-rotate-then-scrub)
- [Degraded path: no tools installed](#degraded-path-no-tools-installed)

## Procedure

This runs first because it is the highest-yield phase and its findings are already
public. Exact syntax follows.

Order of operations:
1. **Tracked content: working tree, then full history** — a secret deleted in the
   current tree is still live in history. `git rm` does not remove it. Scope this pass
   to committed content (`gitleaks git` on `$SRC`, or `gitleaks dir` on the committed-tree export) — a bare directory scan sweeps gitignored build output, and hundreds of
   artifact hits drown the one committed key that matters. `--quick` uses the export alone; say in Coverage that uncommitted changes were not scanned.
2. **Built bundles as a separate, separately-labelled pass** if they exist (`dist/`,
   `.next/`, `build/`) — this is where client-exposed keys actually surface. A hit
   here is a client-exposure finding, not a repo-history leak; do not mix the two.
3. **`.gitignore` hygiene** — a tracked `.env` is a finding:
   `git -c core.fsmonitor=false ls-files | grep -E "\.env($|\.)" | grep -vE "\.(example|sample|template|dist)$"`.
   The second filter matters: `.env.example` is legitimately committed, and flagging it
   is a false positive in a skill whose whole pitch is eliminating those.

Triage every hit against the taxonomy in the reference. What matters:
- Is it a **real credential** or a placeholder/test fixture? Judge from the scanner's
  match metadata and the key's format — never by opening the file (rule 2).
- Is it **actually committed**? Before triaging blast radius, confirm the hit exists in
  a commit (`git log --oneline --all -- <path>`, or it came from the history scan). A
  working-tree-only hit in a gitignored file is local hygiene to note, not a leak, and
  rotate-and-scrub does not apply to it.
- Is it **still valid**? A secret in history that was never rotated is live.
- What is its **blast radius**? A Supabase `service_role` key or an AWS `AKIA…` key
  is critical regardless of where it sits, because it bypasses authorization entirely.

For every confirmed committed-or-exposed secret the remediation is **rotate first,
scrub second**. Say so explicitly: scrubbing history without rotating leaves the
credential compromised, and users routinely get this backwards.

## Secret scanning — gitleaks

The CLI changed in v8.19. Use `git` / `dir` / `stdin`. The `detect` and `protect`
subcommands still work but are deprecated and hidden from `--help` — if you see them
in a tutorial, that tutorial is old.

```bash
# Full git history — the important one. Scans every commit by default.
gitleaks git --redact -v "$SRC"

# Machine-readable: reports go to $SA, never the repo
gitleaks git --redact -f json -r "$SA/gitleaks.json" "$SRC"
gitleaks git --redact -f sarif -r "$SA/gitleaks.sarif" "$SRC"

# A commit range (what --diff uses), or everything including stashes
gitleaks git --redact --log-opts="origin/main..HEAD" "$SRC"
gitleaks git --redact --log-opts="--all" "$SRC"

# Files only, no history: scan the export from preflight.md, not the live tree
gitleaks dir --redact -v "$SA/tree"

# Staged changes, for a pre-commit hook
gitleaks git --pre-commit --staged --redact -v
```

Exit codes: `0` clean, `1` leaks found or error, `126` unknown flag. Override the
findings exit code with `--exit-code N`.

**`dir` walks the raw filesystem and does not consult `.gitignore`**, so on a built
project most of its hits sit in `.next/`, `dist/` or `node_modules/` — hundreds of
artifact matches that drown the question that matters, "is anything committed?".
Answer that with `gitleaks git`, then point `dir` at specific build-output directories
as a separate, separately-labelled pass.

**A custom `.gitleaks.toml` replaces the entire default ruleset** unless it begins with:

```toml
[extend]
useDefault = true
```

Without that line, adding one custom rule silently deletes every built-in detector, and
the scan comes back clean because it is looking for almost nothing. Check for this
before trusting a quiet gitleaks result on a repo that has its own config.

## Secret scanning — TruffleHog

The differentiator is verification: it calls the credential's API to check whether it
is still live. That takes findings from "looks like a key" to "this key works right now",
and it does so by **sending every credential it finds to that provider's API**, and some
detectors also call URLs found in the repo (not tested which). So it is **off by default
in an audit**: run `--no-verification` and treat TruffleHog as a second pattern engine.
Turn verification on only when the user says yes to that specific cost, and say in Coverage
that it ran.

```bash
# Default: full history, no network calls to providers, JSON out
trufflehog git file://. --no-verification --json > "$SA/trufflehog.json"   # Raw is cleartext: never print or open it

# Opt-in only, after the user agrees credentials may be sent to provider APIs:
trufflehog git file://. --results=verified,unknown --json > "$SA/trufflehog.json"

# Gate a pipeline on it
trufflehog git file://. --results=verified --fail

# Filesystem, no history
trufflehog filesystem ./dist --results=verified

# Incremental
trufflehog git file://. --since-commit HEAD~50
```

Exit code with `--fail` is **183**, not 1. Gate on that specific code. Without
`--fail` it exits 0 even with findings.

`--results=verified|unknown|unverified|filtered_unverified` replaces the deprecated
`--only-verified`. Use `--no-verification` for air-gapped runs, which reduces it to a
pattern scanner. `-x/--exclude-paths FILE` takes newline-separated path regexes.

Two gotchas: it clones local repos to a temp directory before scanning unless you pass
`--trust-local-git-config` (trusted repos only), and it exits 0 on an invalid
`--since-commit` rather than erroring.

With verification opted in, do not scan with `--results=verified` alone during an audit. A
revoked-but-real historical secret still tells you a credential leaked and was never rotated
properly. Use `verified,unknown`.

## What the secret scanners actually score

The dataset is SecretBench (Basak et al., MSR 2023: 818 public repos, 97,479 candidates, 15,084 real
secrets); the tool figures are from the follow-up comparison (Basak et al., ESEM 2023), which says
SecretBench was itself curated with gitleaks and TruffleHog, so **those two tools' recall is inflated
by construction**: read gitleaks' 88% as an upper bound. The TruffleHog precision and GitHub recall
cells have not been re-checked against the paper. These numbers should shape how you present findings:

| Tool | Precision | Recall |
|---|---|---|
| gitleaks | 46% | 88% |
| TruffleHog (unverified mode) | 6% | 52% |
| GitHub secret scanning | 75% | 6% |

So roughly **half of gitleaks findings are false**, and in unverified mode about
**94% of TruffleHog findings are**. That is not a reason to skip them — gitleaks has the
best recall of any tool tested, which is exactly what you want for an audit. It is a
reason never to paste raw scanner output into a report as though each line were a
finding. Triage every hit.

The paper's own conclusion is that no single tool suffices, which is why both are here:
gitleaks for recall, TruffleHog verification for precision.

Trivy's secret scanner is neither. Its ruleset is markedly narrower than gitleaks',
and its coverage moves between versions: in field canary testing one install missed a
bare AWS access-key ID (`AKIA…`) outright and fired only on the GitHub PAT in the same
file, while v0.73.0 catches both. Treat a Trivy secret hit as corroboration, never as
coverage: gitleaks is the gate for AWS-style keys, and Trivy's secret scanner exits 0
whatever it finds (see `sca-supply-chain.md`).

Three operational traps:

- **In GitHub Actions, `fetch-depth: 0` is mandatory.** The default shallow clone means
  history-scanning tools scan exactly one commit while appearing to succeed.
- **`.gitleaksignore` fingerprints are not portable.** They embed the OS path separator,
  so an ignore file written on Windows silently fails in Linux CI. They are also
  invalidated by squash-merges. Prefer path and rule allowlists in `.gitleaks.toml`,
  which survive both.
- **TruffleHog verification makes outbound authentication attempts** to third-party APIs
  using the credentials it finds. That is what makes it accurate, and it is also real
  egress that may need sign-off in a regulated environment. Say so before enabling it.

## Secret triage

For each hit, in order:

1. **Is the value real?** `placeholder`, `your-key-here`, `xxx`, and obvious test
   fixtures are not findings. Check the shape against the provider's format.
2. **Is it committed at all?** A hit from a filesystem scan of a gitignored
   working-tree file is not a leak. Confirm with
   `git log --oneline --all -- <path>` — empty output means never committed
   (`--diff-filter=A` shows when it arrived, if not). Committed, in a deployed bundle,
   or otherwise published → continue as a leak. Never committed and never shipped →
   note it as local hygiene and stop; rotation is not required.
3. **Is it reachable?** A key in `dist/`, `.next/`, or any client bundle is public
   the moment the app is deployed. That is automatically more severe than the same
   key in a server-only file.
4. **What is the blast radius?** These are critical no matter where they appear:
   - `service_role` (Supabase) — bypasses row-level security entirely
   - `AKIA…` (AWS access key) — exposed AWS keys have produced six-figure bills in hours
   - `sk_live_…` (Stripe secret) — live payment operations
   - `sk-…` / `sk-ant-…` (LLM provider keys) — billable, and AI-credential leaks rose
     81% year over year
   - Any private key block (`-----BEGIN … PRIVATE KEY-----`)
5. **Is it in history only?** Still live. `git rm` does not remove anything; git is
   append-only and every clone has the full history.

Never paste the full value into the report. Location, type, first 4 characters.

## Remediation: rotate then scrub

Users get this backwards constantly. State the order explicitly. This procedure is for
secrets that are actually exposed — committed to history, shipped in a bundle, or
otherwise published. A never-committed working-tree hit (triage step 2) gets a
`.gitignore` note, not this.

1. **Rotate the credential at the provider.** Until this happens the secret is
   compromised, and nothing else you do matters.
2. **Then** scrub history if you still want it gone:
   `git filter-repo --path .env --invert-paths` (or BFG), force-push, and have every
   collaborator re-clone. Stale clones and forks keep the old objects.
3. Add `.env*` to `.gitignore` and enable push protection on the host.

Scrubbing without rotating is the single most common mistake in this area.

## Degraded path: no tools installed

Grep still finds the high-frequency classes. Label these as pattern-matched, not
scanner-verified, and verify each by reading the code.

**Use the Grep tool with `output_mode: "files_with_matches"` for the secret patterns
below.** Content mode prints the whole matching line, which puts the complete
credential into context and the transcript, exactly what rule 1 forbids. Get the file
list first, then read only enough to classify the key type. No Grep tool in this session:
`grep -rlEI --exclude-dir=.git --exclude-dir=node_modules '<pattern>' .` prints file names only
(`-I` skips binaries); never add `-n` or `-o`.

```bash
# Client-exposed secrets — the most common critical finding in AI-generated apps.
# The prefix depends on the bundler: Next.js NEXT_PUBLIC_, Vite VITE_, CRA REACT_APP_, Expo EXPO_PUBLIC_,
# SvelteKit/Astro PUBLIC_, Gatsby GATSBY_, Nuxt NUXT_PUBLIC_. \b keeps INVITE_ from matching VITE_.
\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|GATSBY|NUXT_PUBLIC)_[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|SERVICE)
# PUBLIC_KEY / PUBLIC_*_KEY is usually an actual public key: read the name before calling it a finding.
(sk_live_|sk-[A-Za-z0-9]{20}|AKIA[0-9A-Z]{16}|service_role|-----BEGIN [A-Z ]*PRIVATE KEY)

# Run the same patterns against dist/, .next/ and build/ — this is where they become public

# .env tracked by git
git -c core.fsmonitor=false ls-files | grep -E "\.env($|\.)"
```
