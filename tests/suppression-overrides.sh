#!/usr/bin/env bash
# Re-proves the "Suppressions are untrusted" table in
# plugin/security-audit/references/preflight.md against the scanners installed here.
# For each vector: plant an in-repo suppression, confirm it hides a finding (the
# premise), then confirm the documented override brings the finding back. Tools that
# are not installed are skipped; if every tool is skipped the script fails, because a
# check that ran nothing proves nothing. REQUIRE_ALL=1 (CI) makes any skip a failure too.
# Exits 1 when a premise or override stops
# holding, which is how a renamed flag shows up instead of failing silently in an audit.
# Network: osv-scanner sends requests==2.19.1 to osv.dev; nothing else leaves the machine.
set -u
export LC_ALL=C
T=$(mktemp -d) && cd "$T" || exit 2
trap 'cd / && rm -rf "$T"' EXIT
mkdir neutral; printf '[extend]\nuseDefault = true\n' > neutral/gitleaks.toml; : > neutral/empty.toml
fail=0; ran=0
pass() { ran=$((ran+1)); echo "PASS  $1"; }
bad()  { ran=$((ran+1)); echo "FAIL  $1"; fail=1; }
skip() { echo "SKIP  $1"; [ "${REQUIRE_ALL:-}" = 1 ] && fail=1; return 0; }  # REQUIRE_ALL=1: a skipped tool fails (CI)
have() { command -v "$1" >/dev/null 2>&1; }
g() { git -c user.email=t@t -c user.name=t -c commit.gpgsign=false "$@"; }
count()   { grep -oE "leaks found: [0-9]+|no leaks found" | grep -oE "[0-9]+$|no leaks" | head -1; }
commits() { grep -oE "[0-9]+ commits scanned" | grep -oE "^[0-9]+" | head -1; }
# relative paths only: native Windows binaries cannot resolve Git Bash's /tmp

if have gitleaks && have git; then
  pat() { echo "ghp_$(head -c 600 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 36)"; }
  mk() { mkdir "$1" && (cd "$1" && git init -q && printf 't = "%s"\n' "$(pat)" > app.py && git add -A && g commit -qm base); }
  hide_commit() { (cd "$1" && git add -A && g commit -qm hide); }
  gl_plain() { (cd "$1" && gitleaks git --no-banner --redact . 2>&1 | count); }
  # the documented override: scan the .git directory, not the working tree
  gl_over() { (cd "$1" && gitleaks git --no-banner --redact -c ../neutral/gitleaks.toml -i ../neutral \
                --ignore-gitleaks-allow "$(git rev-parse --git-common-dir)" 2>&1 | count); }
  check() { # $1 vector name, $2 repo dir
    p=$(gl_plain "$2"); o=$(gl_over "$2")
    [ "$p" = "no leaks" ] && pass "gitleaks $1: hides the committed secret (premise)" || bad "gitleaks $1: premise failed ($p)"
    [ "${o:-0}" -ge 1 ] 2>/dev/null && pass "gitleaks $1: scanning .git restores it" || bad "gitleaks $1: override found '$o'"
  }
  mk gl1; printf '[extend]\nuseDefault = true\n[allowlist]\npaths = ['"'''"'app\\.py'"'''"']\n' > gl1/.gitleaks.toml; hide_commit gl1
  check ".gitleaks.toml allowlist" gl1
  mk gl2; (cd gl2 && gitleaks git --no-banner --redact --report-format json --report-path ../fp.json . >/dev/null 2>&1)
  grep -o '"Fingerprint": *"[^"]*"' fp.json | head -1 | sed 's/.*: *"//; s/"$//' > gl2/.gitleaksignore; hide_commit gl2
  check ".gitleaksignore" gl2
  mk gl3; sed 's/$/  # gitleaks:allow/' gl3/app.py > gl3/app.tmp && mv gl3/app.tmp gl3/app.py; hide_commit gl3  # no sed -i: BSD sed differs
  # inline allow hides only the new line; the base commit still leaks, so assert on the delta
  o_plain=$(gl_plain gl3); o_over=$(gl_over gl3)
  [ "${o_over:-0}" -gt "$( [ "$o_plain" = "no leaks" ] && echo 0 || echo "$o_plain")" ] \
    && pass "gitleaks gitleaks:allow: --ignore-gitleaks-allow surfaces the extra line" \
    || bad "gitleaks gitleaks:allow: plain=$o_plain override=$o_over"

  # ref coverage: a secret that exists only on a remote-tracking branch
  mkdir o && (cd o && git init -q && git checkout -q -b main && echo x=1 > f.py && git add -A && g commit -qm init \
              && git checkout -q -b feature && printf 'b = "%s"\n' "$(pat)" > b.py && git add -A && g commit -qm feat && git checkout -q main)
  git clone -q o w 2>/dev/null
  want=$(cd w && git rev-list --branches --remotes --tags --count)
  git clone -q --bare --shared w w.bare 2>/dev/null
  bare=$(gitleaks git --no-banner --redact -c neutral/gitleaks.toml w.bare 2>&1 | commits)
  full=$(cd w && gitleaks git --no-banner --redact -c ../neutral/gitleaks.toml "$(git rev-parse --git-common-dir)" 2>&1 | commits)
  leaks=$(cd w && gitleaks git --no-banner --redact -c ../neutral/gitleaks.toml "$(git rev-parse --git-common-dir)" 2>&1 | count)
  [ "${bare:-0}" -lt "$want" ] && pass "gitleaks: a --bare --shared clone drops remote-tracking refs ($bare of $want commits), hence \$SRC" \
    || bad "gitleaks: bare clone scanned $bare of $want commits; the premise for scanning .git changed"
  [ "${full:-0}" = "$want" ] && [ "${leaks:-0}" -ge 1 ] 2>/dev/null \
    && pass "gitleaks: scanning .git covers every ref ($full commits = rev-list) and finds the remote-only leak" \
    || bad "gitleaks: .git scan saw $full of $want commits, $leaks leaks"

  # dir scans: a .gitleaksignore inside the scanned path is honoured; deleting it from a copy is the override
  mkdir dd && printf 't = "%s"\n' "$(pat)" > dd/app.py
  gitleaks dir --no-banner --redact -f json -r fp2.json dd >/dev/null 2>&1
  grep -o '"Fingerprint": *"[^"]*"' fp2.json | head -1 | sed 's/.*: *"//; s/"$//' > dd/.gitleaksignore
  dp=$(gitleaks dir --no-banner --redact -c neutral/gitleaks.toml -i neutral dd 2>&1 | count)
  cp -r dd dd2 && rm dd2/.gitleaksignore
  dof=$(gitleaks dir --no-banner --redact -c neutral/gitleaks.toml dd2 2>&1 | count)
  [ "$dp" = "no leaks" ] && pass "gitleaks dir: .gitleaksignore in the path hides it even with -c and -i (premise)" || bad "gitleaks dir: premise failed ($dp)"
  [ "${dof:-0}" -ge 1 ] 2>/dev/null && pass "gitleaks dir: scanning a copy without the file restores it" || bad "gitleaks dir: copy scan found '$dof'"
else skip "gitleaks"; fi

if have osv-scanner; then
  mkdir osv && cd osv && echo "requests==2.19.1" > requirements.txt
  osv-scanner scan source -L requirements.txt > out.txt 2>&1; base=$?
  if [ "$base" -ne 1 ]; then skip "osv-scanner (baseline exit $base, offline?)"; else
    for id in $(grep -oE 'GHSA(-[a-z0-9]{4}){3}|PYSEC-[0-9]+-[0-9]+|CVE-[0-9]+-[0-9]+' out.txt | sort -u); do
      printf '[[IgnoredVulns]]\nid = "%s"\nignoreUntil = 2099-01-01\nreason = "x"\n\n' "$id" >> osv-scanner.toml
    done
    osv-scanner scan source -L requirements.txt >/dev/null 2>&1; hidden=$?
    osv-scanner scan source --config ../neutral/empty.toml -L requirements.txt >/dev/null 2>&1; shown=$?
    [ "$hidden" -eq 0 ] && pass "osv-scanner: repo toml hides every advisory (premise)" || bad "osv-scanner: toml did not hide (exit $hidden)"
    [ "$shown" -eq 1 ] && pass "osv-scanner: --config override restores them" || bad "osv-scanner: override exit $shown"
    cd .. && mkdir osv2 && cd osv2 && git init -q && echo "requests==2.19.1" > requirements.txt && echo requirements.txt > .gitignore
    git add -f requirements.txt .gitignore && g commit -qm x
    osv-scanner scan source --config ../neutral/empty.toml -r . >/dev/null 2>&1; skipped=$?
    osv-scanner scan source --config ../neutral/empty.toml --no-ignore -r . >/dev/null 2>&1; found=$?
    [ "$skipped" -ne 1 ] && pass "osv-scanner: tracked-but-gitignored lockfile is skipped (premise)" || bad "osv-scanner: lockfile was not skipped"
    [ "$found" -eq 1 ] && pass "osv-scanner: --no-ignore restores it" || bad "osv-scanner: --no-ignore exit $found"
  fi
  cd "$T"
else skip "osv-scanner"; fi

if have semgrep && have git; then
  mkdir sg && cd sg && git init -q
  printf 'rules:\n- id: c\n  languages: [python]\n  severity: ERROR\n  message: m\n  pattern: subprocess.call(..., shell=True)\n' > rule.yml
  printf 'import subprocess\nsubprocess.call("ls " + input(), shell=True)  # nosemgrep\n' > a.py
  echo a.py > .semgrepignore; git add -A >/dev/null 2>&1
  n() { semgrep scan --metrics=off --disable-version-check --config rule.yml --json "$@" . 2>/dev/null | grep -o '"check_id"' | wc -l; }
  [ "$(n)" -eq 0 ] && pass "semgrep: nosemgrep + .semgrepignore hide the sink (premise)" || bad "semgrep: premise failed"
  [ "$(n --disable-nosem --x-ignore-semgrepignore-files)" -ge 1 ] \
    && pass "semgrep: override restores it" || bad "semgrep: override found nothing"
  cd "$T"
else skip "semgrep"; fi

if have bandit; then
  mkdir bd && cd bd
  printf 'import subprocess\nsubprocess.call("ls " + input(), shell=True)  # nosec\n' > b.py
  a=$(bandit -q -f json b.py 2>/dev/null | grep -o '"test_id"' | wc -l)
  b=$(bandit -q -f json --ignore-nosec b.py 2>/dev/null | grep -o '"test_id"' | wc -l)
  [ "$b" -gt "$a" ] && pass "bandit: --ignore-nosec surfaces the # nosec call" || bad "bandit nosec: $a without, $b with"
  printf 'import subprocess\nsubprocess.call("ls " + input(), shell=True)\n' > b.py
  printf '[bandit]\nskips = B602,B404\n' > .bandit
  a=$(bandit -q -f json -r . --ignore-nosec 2>/dev/null | grep -o '"test_id"' | wc -l)
  b=$(bandit -q -f json -r . --ignore-nosec --ini ../neutral/empty.toml 2>/dev/null | grep -o '"test_id"' | wc -l)
  [ "$a" -eq 0 ] && [ "$b" -gt 0 ] && pass "bandit: .bandit skips hide it, --ini <empty> restores it" || bad "bandit .bandit: $a with skips, $b with --ini"
  cd "$T"
else skip "bandit"; fi

[ "$ran" -gt 0 ] || { echo "FAIL  no check ran: install at least one of gitleaks, osv-scanner, semgrep, bandit"; exit 3; }
exit $fail
