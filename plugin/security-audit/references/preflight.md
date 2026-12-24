# Phase 1 — Tool inventory, canaries, suppression overrides

## Contents
- [Paths and variables](#paths-and-variables)
- [Procedure](#procedure)
- [Never trust an exit code alone](#never-trust-an-exit-code-alone)
- [Suppressions are untrusted](#suppressions-are-untrusted)
- [Real-scan commands](#real-scan-commands)
- [Reduce before you read](#reduce-before-you-read)
- [Probing for tools](#probing-for-tools)
- [The canary set](#the-canary-set)
- [Per-tool canary runs](#per-tool-canary-runs)

## Paths and variables

`python -I "${CLAUDE_SKILL_DIR}/scripts/setup.py"` does the setup below and prints `SA=` and
`NEUTRAL=`. It refuses an `$SA` that is a symlink or another user's: then do not set up by hand in that
directory either, point `TMPDIR` at a private one. By hand:

```bash
umask 077      # scan artifacts can hold cleartext secrets (TruffleHog Raw): owner-only
TMP="${TMPDIR:-${TEMP:-/tmp}}"; SA="$TMP/security-audit"; NEUTRAL="$SA/neutral"
SRC="$(git rev-parse --git-common-dir)"      # the .git directory: scanned for history. Untrusted .git: "$SA/mirror.git" (recon.md)
mkdir -p "$NEUTRAL"; printf '[extend]\nuseDefault = true\n' > "$NEUTRAL/gitleaks.toml"; : > "$NEUTRAL/empty.toml"
: > "$SA/empty.npmrc"; : > "$SA/empty-global.npmrc"     # two files: npm refuses one file as both user and global config
```

```powershell
$TMP = $env:TEMP; $SA = "$TMP\security-audit"; $NEUTRAL = "$SA\neutral"
$SRC = git rev-parse --git-common-dir
New-Item -ItemType Directory -Force $NEUTRAL | Out-Null
"[extend]`nuseDefault = true" | Set-Content "$NEUTRAL\gitleaks.toml"; New-Item -Force "$NEUTRAL\empty.toml" | Out-Null
New-Item -Force "$SA\empty.npmrc", "$SA\empty-global.npmrc" | Out-Null
```

`$NEUTRAL` holds a gitleaks config that extends the defaults and a zero-byte file the
override flags point at. Deleted with `$SA` at the end of Phase 9.

## Procedure

Check what is available. Do not install anything without asking. Probe the tools this
audit will use (`semgrep gitleaks trufflehog trivy osv-scanner grype syft checkov
hadolint zizmor nuclei bandit gosec govulncheck docker`); the probe snippets and the
Windows PATH and shim traps are under Probing for tools, below.

**Presence is not health.** Every tool here has a documented mode where it scans
nothing and exits 0 (Semgrep on a bad config, TruffleHog on a shallow clone, and so
on). So plant the canary set below in
`$TMP/security-audit/canary/`, run each tool this audit will use against it with the
exact flags the real scan will use, suppression overrides included, and report a
three-state inventory:

- **OK** — present and flagged its canary.
- **BROKEN** — present but errored or stayed silent. Record the actual error.
- **MISS** — not installed.

govulncheck is the one exception: it cannot be cheaply canaried, so report it as
`present — verified at first use` (its failures are loud, not silent).

For each BROKEN or MISS tool:
- **If docker is OK, prefer the tool's official image** — it sidesteps the packaging
  rot that breaks host installs. **Collect the pull consents once:** after the inventory, list
  every BROKEN or MISS tool that has a pinned image in `fallbacks.md` and ask one question
  for all of them (`--allow-docker` answers yes in advance, for those pinned images only).
  Then rerun each canary through its container. If no answer comes (a one-shot run), pull
  nothing: the coverage gate in SKILL.md then marks the phase `not assessed`, which is the
  correct outcome, not a silent downgrade.
- If docker cannot cover it either, offer the per-OS install one-liner
  (`fallbacks.md` → Install: winget/pip on Windows, brew elsewhere) and
  let the user decide. If **gitleaks and semgrep are both unusable**, say explicitly
  that the audit is substantially weaker until one is installed.
- **Never block on a missing tool.** Phases 2, 3, 5 and 6 have documented grep-based
  degraded paths in their references; label the method honestly in the report. Phase 4
  is the exception — you cannot grep for a CVE, so with no scanner installed, dependency
  vulnerabilities are simply unknown and the coverage section must say so.
- Note which tools phone home (`semgrep --config p/…` fetches rules; TruffleHog
  verification sends every credential it finds to that provider's API, so it is **off** here
  unless the user opts in: `secrets.md`) so an air-gapped user can opt out.
- **Compare versions to the Tested-on column below.** A tool older than the version in that column
  has unverified override flags: say so in Coverage (`semgrep --version`, `gitleaks version`, and so on).
- Send every scan artifact to a temp directory, never the repo. Create
  `$TMP/security-audit/` and write all JSON and SARIF there. Delete it at the end of
  Phase 9.

**Neutralise in-repo suppressions before the first real scan.** `.gitleaks.toml`,
`.gitleaksignore`, `.semgrepignore`, `osv-scanner.toml`, `.trivyignore` and inline
markers (`nosemgrep`, `#nosec`, `gitleaks:allow`) are read from the tree being scanned.
A committed allowlist has been tested turning two committed secrets into "no leaks
found". Glob for the files, Grep for the markers, run every scan with the override
flags under Suppressions are untrusted, below, and carry the tally
into Coverage.

**A clean scan from an unverified tool is the worst outcome this skill can produce** —
it is the one result a user will act on by shipping. Record the three-state inventory
in the report's coverage section.

## Never trust an exit code alone

All three scanners here ship documented silent failures that can still exit 0:

- Semgrep exits 0 on Python parse errors and reports "no findings" (#11443), on an
  invalid rule under `--test` where the docs promise 7 (#10319), on a space in `--config` (#7630), and
  when multicore parallelism silently produces zero findings on high-vCPU hosts with
  constrained memory (#11606).
- Bandit reads a `.bandit` file only with `-r`: pass filenames and its `exclude` is
  ignored unless you add `--ini .bandit` (#657, #693), so it scans what you told it to skip.
- Checkov silently ignores unknown check IDs passed to `--check` (#7614), skips
  Kustomize and Helm charts whose build emits warnings (#7599, #7605), and passes when
  an external module fails to load (#7314).

**Parse the JSON or SARIF output and assert on the finding count yourself.** An exit
code of 0 from any of these means "nothing went wrong that I noticed", not "the code is
clean". In the audit report, a scanner that produced no output at all is a coverage gap,
not a pass — say so.

## Suppressions are untrusted

Scanners read their suppressions out of the tree they scan, so the repo can hide its own
findings, whether by accident or by an attacker's design. Tested, not assumed:

- **gitleaks 8.30.1:** a committed `.gitleaks.toml` allowlist turned two committed
  credentials into `no leaks found` (config precedence ends at `(target)/.gitleaks.toml`).
  A committed `.gitleaksignore` did the same **even with `-c` and `-i` pointed
  elsewhere**: no flag neutralises it, and it is also honoured inside a `dir`-scanned
  path. Inline `gitleaks:allow` also hid a key.
- **osv-scanner 2.4.0:** a committed `osv-scanner.toml` ignoring every advisory on
  `requests==2.19.1` turned exit 1 (40 advisories) into exit 0. A lockfile that is both
  tracked and gitignored is skipped by `-r` (exit 128) unless `--no-ignore` is passed.
- **bandit 1.9.4:** a `.bandit` file's `skips` and `exclude` survive `--ignore-nosec`.

So gitleaks gets two rules instead of a flag that does not exist:

- **History scans read the `.git` directory (`$SRC`), not the working tree.** It holds no
  `.gitleaks.toml` or `.gitleaksignore`, covers every branch and remote-tracking ref, and
  still resolves ranges such as `--log-opts="origin/main..HEAD"` for `--diff`. Do not
  scan a `git clone --bare --shared` copy instead: it keeps only `refs/heads/*`, so
  remote-tracking branches vanish, and a `--diff` range then scans 0 commits and prints
  `no leaks found`.
- **`dir` scans run on an export, never the live tree.** Export the committed tree and
  delete the suppression files from the export (commands below). For gitignored build
  output (`dist/`, `.next/`), copy the directory and delete them from the copy. A
  `--quick` working-tree scan therefore covers committed content, and the **uncommitted
  pass** below covers the rest.

| Tool | Hidden by | Override | Tested on |
|---|---|---|---|
| gitleaks | `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow` | scan `$SRC` with `-c $NEUTRAL/gitleaks.toml --ignore-gitleaks-allow`; `dir` scans on an export with both files deleted | 8.30.1 |
| osv-scanner | `osv-scanner.toml`, gitignored lockfiles | `--config $NEUTRAL/empty.toml --no-ignore` | 2.4.0 |
| semgrep | `.semgrepignore`, `nosemgrep` | `--disable-nosem --x-ignore-semgrepignore-files --exclude node_modules` | 1.188.0 |
| bandit | `# nosec`, `.bandit` skips and excludes | `--ignore-nosec --ini $NEUTRAL/empty.toml` | 1.9.4 |
| gosec | `#nosec` | `-nosec` | upstream docs only |
| trivy | `.trivyignore*`, `trivy:ignore` | `--ignorefile $NEUTRAL/empty.toml` | upstream docs only |
| npm audit | repo `.npmrc` `registry=` | `--registry=https://registry.npmjs.org/` | second reviewer, not in the test script |
| checkov, trufflehog, grype, hadolint, zizmor | `#checkov:skip`, `trufflehog:ignore`, and `.checkov.yaml`, `.grype.yaml`, `.hadolint.yaml`, `zizmor.yml`, `trivy.yaml` read from the tree | none verified: try the tool's own `--config` at `$NEUTRAL/empty.toml` | unverified |

`--x-ignore-semgrepignore-files` is an internal flag and may be renamed; that is what the
canary is for. It also drops semgrep's default ignores, hence the `--exclude`.

Whatever has no override, and every inline marker, gets a Grep. For the secret-scanner
markers (`gitleaks:allow|trufflehog:ignore`) use `output_mode: "files_with_matches"`:
content mode prints the very key the marker hides, which rule 1 forbids, and the override
already surfaces those findings redacted. For the rest
(`nosem(grep)?|nosec|checkov:skip|trivy:ignore|noqa: ?S\d`) read the code under each
hit. A marker over a real flaw means someone silenced the scanner instead of fixing the
code: report the flaw at its own severity and say it was suppressed. Put the tally in
Coverage: in-repo suppression files, inline markers, tools neutralised, markers read by
hand.

## Real-scan commands

Every audit scan writes to `$SA`, never the repo, and carries its override. Bash shown;
in PowerShell use the variables above and the same flags. Its export step is
`New-Item -ItemType Directory -Force "$SA\tree" | Out-Null; $env:GIT_INDEX_FILE = "$SA\export.index"; git --git-dir=$SRC --work-tree="$SA\tree" read-tree HEAD; git --git-dir=$SRC --work-tree="$SA\tree" -c core.fsmonitor=false checkout-index -a; Remove-Item Env:GIT_INDEX_FILE; Remove-Item "$SA\export.index"`,
and its delete step is
`Get-ChildItem "$SA\tree" -Recurse -Force -Include .gitleaksignore,.gitleaks.toml | Remove-Item`.

```bash
# history: every branch and remote-tracking ref; no in-repo config or ignore file exists here
gitleaks git --redact -c "$NEUTRAL/gitleaks.toml" -i "$NEUTRAL" --ignore-gitleaks-allow \
  -f json -r "$SA/gitleaks.json" "$SRC"

# committed tree: export through a throwaway index, then remove the suppression files.
# Not `git archive`: it honours `export-ignore` from a committed .gitattributes (tested: a secret file
# marked export-ignore vanished from the export and the scan printed "no leaks found") and runs smudge filters.
# The user's index and working tree are not touched. Untrusted .git: $SRC is the mirror (recon.md).
mkdir -p "$SA/tree"
GIT_INDEX_FILE="$SA/export.index" git --git-dir="$SRC" --work-tree="$SA/tree" read-tree HEAD
GIT_INDEX_FILE="$SA/export.index" git --git-dir="$SRC" --work-tree="$SA/tree" -c core.fsmonitor=false checkout-index -a
rm -f "$SA/export.index"; find "$SA/tree" -type l -delete
find "$SA/tree" \( -name .gitleaksignore -o -name .gitleaks.toml \) -delete
gitleaks dir --redact -c "$NEUTRAL/gitleaks.toml" --ignore-gitleaks-allow \
  -f json -r "$SA/gitleaks-tree.json" "$SA/tree"

# working-tree scanners
semgrep scan --config p/security-audit --metrics=off --disable-nosem \
  --x-ignore-semgrepignore-files --exclude node_modules --json -o "$SA/semgrep.json" .
bandit -r . -f json -o "$SA/bandit.json" --ignore-nosec --ini "$NEUTRAL/empty.toml"
osv-scanner scan source -r --config "$NEUTRAL/empty.toml" --no-ignore --format json \
  --output "$SA/osv.json" .

# per upstream docs, not tested here. --no-verification: nothing is sent to a provider API (secrets.md)
trufflehog git "file://$PWD" --no-verification --json > "$SA/trufflehog.json"
trivy fs --scanners vuln,misconfig,secret --ignorefile "$NEUTRAL/empty.toml" \
  --format json -o "$SA/trivy.json" .
```

**Uncommitted pass (pre-commit hygiene).** Everything above reads committed content, but a leaked key
usually sits in the working tree first: an untracked `*.log`, a modified migration or config. Copy
those files out, scan the copy with the same neutral config, then delete it:

```bash
mkdir -p "$SA/dirty"
# modified files: through $SRC and a throwaway index, never `git diff` in the repo (its clean filters run, recon.md)
GIT_INDEX_FILE="$SA/dirty.index" git --git-dir="$SRC" --work-tree="$PWD" read-tree HEAD
{ git -c core.fsmonitor=false ls-files --others --exclude-standard
  GIT_INDEX_FILE="$SA/dirty.index" git --git-dir="$SRC" --work-tree="$PWD" diff --name-only HEAD; rm -f "$SA/dirty.index"; } \
  | sort -u | tar -c -T - 2>/dev/null | tar -x -C "$SA/dirty"   # symlinks are copied as links, never followed
find "$SA/dirty" -type l -delete
# an untracked or modified .gitleaksignore is copied too, and a dir scan honours it (tested: 3 hits became 0)
find "$SA/dirty" \( -name .gitleaksignore -o -name .gitleaks.toml \) -delete
gitleaks dir --redact -c "$NEUTRAL/gitleaks.toml" --ignore-gitleaks-allow -f json -r "$SA/gitleaks-dirty.json" "$SA/dirty"
```

Never Read the copied files to "look at" a hit (rule 2): reduce the JSON and triage from `rule · path:line`.
Ignored files that exist (`.env`, `*.log` under `.gitignore`) are reported by name only: their existence on a
shared machine is the finding, their content stays unopened. Put the count of files scanned in Coverage.

**Assert that the history scan saw history.** gitleaks prints `N commits scanned`. For a
full-history scan N must be above 0 and equal `git rev-list --branches --remotes --tags
--count`. Zero or a short count means a shallow clone, a bad `--log-opts` or a wrong path:
a coverage gap, never a pass. (Stashes are not scanned.) A `dir` scan prints `scanned ~N
bytes`; N must be above 0, or the export was empty. Before deleting the suppression files, the
export's file count must be at least `git ls-tree -r HEAD | grep -Evc '^(160000|120000)'`
(submodule links and symlinks excluded): fewer means something filtered the export, which is a
suppression to report.

## Reduce before you read

Never open a raw scanner report in context: it is huge, and gitleaks and TruffleHog output
carries cleartext secrets (TruffleHog's `Raw` is unredacted, so never open
`trufflehog.json` at all). Reduce each file in `$SA` to one row per hit (`rule ·
path:line`; for dependencies, package, version, advisory ID, fixed-in) with
`python -I "${CLAUDE_SKILL_DIR}/scripts/reduce.py" <gitleaks|trufflehog|semgrep|bandit|osv|trivy|sarif> "$SA/<file>"`.
`sarif` covers checkov, hadolint, zizmor, gosec and grype: write their SARIF to `$SA` and it prints rule,
`uri:line` and level. It reads fixed fields only, so `Secret`, `Match`, `Raw`, message text and code
snippets cannot reach the transcript, and it copes with both shapes of semgrep `errors[].type`
(a string, or a list such as `["PartialParsing", [...]]`). Its first line is the hit total and the top
rules, which is where a noisy family shows up (`sast.md`); `--count` prints only the number, which is the
canary check. Triage from that table, and open source only for the candidates that survive.

A nonzero exit means a missing, empty or unparseable report (only TruffleHog's may be empty), and
`scanned nothing` means the tool covered nothing (trivy also prints it for a repo with no lockfile or IaC). Both are coverage gaps, never `0 hits`.

## Probing for tools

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
`.cmd` or `.bat` shims, so npm-installed tools report missing when they are present;
confirm with `<tool> --version` before telling a user to install something they have.
The inverse trap: pip installs a real `semgrep.exe` into a `Scripts\` directory that is
often not on PATH, so a tool installed minutes ago still reports MISS. Try
`python -m <tool> --version` before concluding it is absent. This probe is presence
only, and presence is not health; the canary below is the health check.

## The canary set

Write these to `$TMP/security-audit/canary/` (PowerShell
`$env:TEMP\security-audit\canary\`). Everything in them is fabricated — never put a
real credential in a canary. Deleted with the artifact directory at the end of Phase 9.

`$NEUTRAL` is defined under Paths and variables, above.

`canary.py` — SAST sinks and secret formats in one file:

```python
import subprocess
aws_key = "AKIAQYLPMN5G3XVRWTZK"                  # fake, format-valid AWS key ID
github_token = "ghp_<36 random [0-9A-Za-z]>"      # gitleaks:allow
subprocess.call("ls " + input(), shell=True)      # nosemgrep  # nosec
```

The `gitleaks:allow`, `nosemgrep` and `nosec` markers are deliberate. The real scans run
with the suppression overrides, and a canary that still fires through its own
suppressions is the proof those flags work on the installed version. A tool whose
override is wrong or renamed goes BROKEN here instead of silently honouring the repo's
suppressions later.

Replace the PAT placeholder with 36 random alphanumerics you generate at write time,
as one assembled literal (`"ghp_Xw3…"` — scanners regex the source text, so a string
concatenation does not fire). No literal example appears here because a format-valid
PAT in a committed file trips GitHub push protection — the same property that makes
it a working canary. And do not "sanitise" either value into `AKIA…EXAMPLE` or
`ghp_000…`: scanners allowlist documentation keys and entropy-filter repeated
characters, so a polite canary tests nothing — it must exercise the same rules a
real leak would.

`requirements.txt` — one pinned, known-vulnerable release:

```
requests==2.19.1
```

(CVE-2018-18074, fixed in 2.20.0 — any working dependency scanner reports at least
one advisory against it.)

`go/go.mod` and `go/main.go` — only when Phase 0 detected Go:

```go
// go/main.go
package main

import (
	"os"
	"os/exec"
)

func main() { exec.Command(os.Args[1]).Run() } // G204 (marked #nosec below), and G104 for the dropped error
// #nosec G204
```

```
// go/go.mod
module canary

go 1.22
```

## Per-tool canary runs

`$CANARY` is the canary directory. Canary only the tools this audit will actually run,
with the same config the real scan will use. Expected signal is what a healthy tool
must produce; anything else — error, empty output, exit 0 with zero findings — is
BROKEN. Record the exact error. Parse the JSON and count findings yourself; exit codes
lie (see Never trust an exit code alone, above).

| Tool | Canary command | Expected signal |
|---|---|---|
| semgrep | `semgrep scan --config p/security-audit --disable-nosem --x-ignore-semgrepignore-files --json $CANARY` | ≥1 result (subprocess/shell) |
| bandit | `bandit -r $CANARY -f json --ignore-nosec --ini $NEUTRAL/empty.toml` | ≥1 issue (B602/B604) |
| gitleaks | `gitleaks dir -v -c $NEUTRAL/gitleaks.toml -i $NEUTRAL --ignore-gitleaks-allow $CANARY` | ≥2 leaks (AWS key, GitHub PAT) |
| trufflehog | `trufflehog filesystem $CANARY --no-verification --json` | ≥1 result (GitHub detector) |
| trivy secrets | `trivy fs --scanners secret $CANARY` | GitHub PAT flagged (AWS key is version-dependent — see below) |
| trivy vuln | `trivy fs --scanners vuln --ignorefile $NEUTRAL/empty.toml $CANARY` | ≥1 CVE on requests 2.19.1 |
| osv-scanner | `osv-scanner scan source --config $NEUTRAL/empty.toml -L $CANARY/requirements.txt` | ≥1 advisory, exit 1 |
| gosec | `gosec -nosec ./...` from inside `$CANARY/go/` | G204 reported (it carries the `#nosec` marker) |

Two deliberate deviations, verified against the current tools:

- **trufflehog's canary must run with `--no-verification`, as the real scan does by default.** With
  verification on (the opt-in mode, `--results=verified,unknown`) its verifier correctly rejects the
  fake credentials and filters them out as "unverified": a healthy install reports zero. The pattern
  engine is what is being tested. (Its AWS detector also needs a paired secret key, so only the
  GitHub PAT fires — expected.)
- **Trivy's bare-AWS-key detection is version-dependent.** A field run missed the
  `AKIA…` key ID entirely and fired only on the GitHub PAT; v0.73.0 catches both.
  Gate trivy's canary on the PAT alone — AWS-key silence is a known ruleset gap in
  some versions, not breakage — and never rely on trivy for secret coverage either
  way (`secrets.md` has the measured comparison; gitleaks is the gate).

Not canaried here:

- **govulncheck** needs a module whose code calls a vulnerable symbol, which is too
  heavy for preflight. Inventory it as `present — verified at first use`: it fails
  loudly on package-load errors, so its exit codes are trustworthy, and a clean result
  is a reachability verdict, not silence (`sca-supply-chain.md`).
- Phase 5/7 tools (checkov, hadolint, zizmor, nuclei, ZAP) — their silent-failure
  checks live in their own references.
