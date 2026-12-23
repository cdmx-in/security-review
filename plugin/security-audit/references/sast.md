# Phase 3 — SAST

Verified tool syntax. Flags changed recently in Semgrep; most blog posts online are stale.

Run the assembled commands in `preflight.md` → Real-scan commands (override flags, output to `$SA`).

## Contents
- [Closing semgrep errors](#closing-semgrep-errors)
- [Noisy rule families](#noisy-rule-families)
- [What Semgrep Community Edition actually does](#what-semgrep-community-edition-actually-does)
- [SAST — Semgrep](#sast--semgrep)
- [SAST — Bandit (Python)](#sast--bandit-python)
- [SAST — gosec (Go)](#sast--gosec-go)
- [Degraded path: no tools installed](#degraded-path-no-tools-installed)

## Procedure

Run the scanners for the languages detected in Phase 0. Commands and the
false-positive controls follow.

Semgrep is the polyglot baseline and covers JS/TS, Python, Go, Java, C#, Ruby, PHP and
Rust. Add the language-native scanner where one exists: Bandit for Python, gosec for
Go, Brakeman for Rails. Do not run a language's scanner when that language is absent.

**Scope the scan paths.** If Phase 0 found multiple deployables and the audit is scoped
to one, pass explicit paths — `gosec ./cmd/idp/... ./internal/...`, not `./...` — then
check the scanner's emitted file list for out-of-scope paths before triaging. A finding
in a sibling binary is a different system's risk and does not belong in this report
unlabelled.

**Reduce before you read** (`preflight.md`): triage from one row per hit, never from the raw report.
SARIF from any command below goes to `$SA`, never the repo, and through `reduce.py sarif`.

**Triage is the work here.** Scanner output is a candidate list. For each candidate,
open the file and answer:
- What does this code do with untrusted input? Trace the path. Ask that, rather than
  "is this vulnerable" — a leading question produces agreement, and affirmative bias
  in LLM review is documented. Describe behaviour first, judge second.
- Is there a guard the scanner could not see (middleware, a framework default, a
  validation layer upstream)? **Open the guard and read it.** A name, a comment, or a
  call to something called `sanitize()` is a claim, not a control.
- Is the file reachable in production, or is it a test, fixture, script, or example?

Read at function and file granularity, not whole-repo. Detection falls off as
context grows: in one experiment a model found the same bug in 8 of 100 runs at about 27k tokens
of input and in 1 of 100 at about 100k (one model, one bug) — so pulling the entire codebase into one window makes you miss more, not less.

Discard what you cannot substantiate and say how many you discarded. A report of 8
verified findings beats 200 unverified ones, and the user will trust it.

## Closing semgrep errors

`errors[]` in the semgrep JSON are files the engine did not fully analyse. A run with errors is a coverage
gap, never a pass, so close each one or list it. `scripts/reduce.py semgrep` prints one `ERR <type>` row per
error and an error histogram on its second line; read those, not the raw JSON (`type` is sometimes a string
and sometimes a list such as `["PartialParsing", [...]]`, which the script normalises).

| Error type | Procedure |
|---|---|
| `Timeout` | Re-run only those files with a longer limit: `semgrep scan --config p/security-audit --metrics=off --disable-nosem --x-ignore-semgrepignore-files --timeout 120 --json -o "$SA/semgrep-retry.json" <files>`. In a field run 120 seconds cleared a large `daemon.go`. Still timing out: say so, and read the file by hand around any sink the language-native scanner flagged |
| `PartialParsing` | The file was only partly analysed: Semgrep skipped the span it could not parse, and a re-run will not change that. List every such file. For security-relevant ones (handlers, auth, crypto, SQL) read the unparsed span's neighbourhood by hand. Parser gaps are fixed often, so first check `semgrep --version` against the tested version. If you guess the cause from the error spans (an unusual generic or embedded construct, say), label it as inferred |
| any other (`OutOfMemory`, a syntax or lexical error) | List type and count in Coverage. For a syntax error, check the file is really source in the language its extension claims (templates, generated code) before spending time on it |

Put the tally in Coverage (`semgrep errors: 7, closed 4, open 3: <files>`). If `semgrep --version` is older
than the Tested-on column in `preflight.md`, say the override flags are unverified. Open errors on
security-relevant files make SAST "partially assessed" in the coverage gate (SKILL.md), not clean.

## Noisy rule families

When `reduce.py` shows one rule accounting for most hits (in one field run a single `use-of-unsafe-block`
rule was 77% of them), do not triage them one at a time. Apply the family's one-line check: hits that pass go
to **Hardening notes** as a single line with a count, hits that fail go back to normal triage. Bucketing is a
triage decision, not a suppression: the count and the check stay in the report so the reader can disagree.

| Family | Hardening note when | One-line check |
|---|---|---|
| `use-of-unsafe-block` (Rust `unsafe`) | no pointer, length or index in the block comes from a request, file or network read | read the block's inputs; external input reaching it is a candidate |
| `math/rand`, gosec G404, bandit B311 | the value only feeds sleep, jitter, backoff, shuffling or sampling | follow the value to its use; a token, session, OTP, nonce, password or key makes it a finding (`stack-checks.md`, Go) |
| bandit B101 `assert_used`, B404 `import subprocess` | not on a production path, or the import has no call with external input | `assert` that gates auth or validation is stripped under `python -O`: a candidate |
| bandit B105/B106/B107 hardcoded password | the "password" is a field name, label, placeholder or test fixture | read the value: a real-looking secret belongs to Phase 2 |
| gosec G104 unhandled error | the call is `Close`, logging or a metrics flush | a skipped error from an auth, crypto or DB-write call is a candidate |

## What Semgrep Community Edition actually does

Worth knowing before you present its output as authoritative. Semgrep's own README
describes CE as *"suitable for ad-hoc use cases with a high tolerance for false
positives"* and warns it *"will miss many true positives as it can only analyze code
within the boundaries of a single function or file."*

Cross-file and cross-function taint analysis is a paid feature. So CE will not follow
user input from a route handler into a helper module — which is precisely the shape of
most real injection bugs. Treat its findings as leads for your own tracing, and when the
audit reports "Semgrep found nothing", note the single-file limitation as part of the
coverage section rather than implying the code is clean.

Note also that the `semgrep-rules` repository is licensed `NOASSERTION` for internal use
only, separately from the LGPL-2.1 engine. That matters if anyone plans to redistribute
rules. Opengrep is an LGPL-2.1 fork created in response.

## SAST — Semgrep

The polyglot baseline: JS/TS, Python, Go, Java, C#, and more in the free engine.

```bash
semgrep scan --config p/security-audit --config p/owasp-top-ten .

# Fail on findings, SARIF to a file, no telemetry
semgrep scan --config p/security-audit --error --metrics=off --sarif-output="$SA/semgrep.sarif" .

# Only what this branch introduced
semgrep scan --config p/security-audit --baseline-commit=main .
```

Useful rulesets: `p/security-audit`, `p/owasp-top-ten`, `p/cwe-top-25`, `p/secrets`,
`p/jwt`, `p/sql-injection`, plus language packs `p/javascript`, `p/typescript`,
`p/python`, `p/golang`, `p/java`, `p/csharp`.

**Semgrep exits 0 even with findings unless you pass `--error`.** This silently
no-ops many CI setups. Other codes: 2 internal failure, 5 invalid YAML, 7 invalid
rule, 13 invalid API key.

Fully offline: download the ruleset YAML once, then `--config ./rules.yaml`.
`--config auto` and the Pro engine require `semgrep login`; nothing else does.

## SAST — Bandit (Python)

```bash
bandit -r . -f sarif -o "$SA/bandit.sarif"
bandit -r . -ll -ii              # medium+ severity and confidence only, much less noise
bandit -r . -x ./tests,./venv
```

Exit 1 when issues at or above the threshold are found; `--exit-zero` forces 0.

`-ll -ii` is almost always the right default. Bandit at full sensitivity flags every
`assert` in a test suite and buries the real findings.

## SAST — gosec (Go)

gosec loads packages with `go list`, which can run cgo and download toolchains named in `go.mod`.
Run it only on a repo the user confirms is theirs; otherwise skip it and say so in Coverage.

```bash
gosec -fmt sarif -out "$SA/gosec.sarif" ./...
gosec -severity medium -confidence medium -fmt sarif -out "$SA/gosec.sarif" ./...
gosec -exclude-dir=vendor -fmt sarif -out "$SA/gosec.sarif" ./...
```

Exit 0 when clean, 1 on findings or a processing error; `-no-fail` always exits 0.

## Degraded path: no tools installed

Grep still finds the high-frequency classes. Label these as pattern-matched, not
scanner-verified, and verify each by reading the code. Use the Grep tool rather than shelling out: it handles
permissions and paths correctly on Windows.

```bash
# SQL built by string interpolation
grep -rEn "(execute|query|raw)\(.*(f\"|f'|\$\{|\+\s*req\.|%\s*\(|\.format\()" .

# Unsafe deserialization and eval-family sinks
grep -rEn "\b(eval|exec)\(|new Function\(|pickle\.loads|yaml\.load\(" .

# JWT verification disabled
grep -rEn "verify_signature\"?\s*:\s*(false|False)|verify\s*=\s*False|algorithms\s*=\s*\[?\s*['\"]?none" .

# Tokens in localStorage (readable by any XSS)
grep -rn "localStorage.setItem.*[Tt]oken\|localStorage.*jwt" .
```
