#!/usr/bin/env bash
# Re-proves "vet the tree" in plugin/security-audit/references/recon.md, and the export and uncommitted
# pass in preflight.md, against a planted hostile repo. Each vector is checked twice: the premise
# (ordinary git really does run the planted command or lose the file) and the documented safe form
# (it does not). A premise that stops holding fails too: then the docs describe a threat that no
# longer exists, or this test stopped testing it. Needs git; the gitleaks checks are skipped
# without it (REQUIRE_ALL=1 makes a skip a failure). Nothing leaves the machine.
set -u
export LC_ALL=C
T=$(mktemp -d) && cd "$T" || exit 2
trap 'cd / && rm -rf "$T"' EXIT
W=$(pwd -W 2>/dev/null || pwd)          # a path native git understands (Git Bash: C:/..., else as is)
fail=0
pass() { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; fail=1; }
skip() { echo "SKIP  $1"; [ "${REQUIRE_ALL:-}" = 1 ] && fail=1; return 0; }
ran()  { ls "$T"/MARK_* >/dev/null 2>&1; r=$?; rm -f "$T"/MARK_*; return $r; }   # did anything execute?
runs() { ( eval "$2" ) >/dev/null 2>&1; ran && pass "premise: $1" || bad "premise gone: $1 no longer executes repo config"; }
safe() { ( eval "$2" ) >/dev/null 2>&1; ran && bad "$1 executed repo config" || pass "safe: $1"; }
pat()  { echo "ghp_$(head -c 600 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 36)"; }   # fabricated, never real
new()  { mkdir "$1" && cd "$1" && git init -q && git config user.email t@t && git config user.name t && git config commit.gpgsign false; }

# --- a repo whose .git/config runs commands -------------------------------------------------
new hostile
printf 'x = 1\n' > app.py; printf '* filter=evil\n*.py diff=evil\n' > .gitattributes
git add -A >/dev/null 2>&1; git commit -qm base
h=$(printf '../../outside-secret' | git hash-object -w --stdin)
git update-index --add --cacheinfo 120000,"$h",config.link; git commit -qm link
printf '#!/bin/sh\ntouch "%s/MARK_fsmonitor"\n' "$W" > "$T/fsmon.sh"; chmod +x "$T/fsmon.sh"
git config core.fsmonitor "$W/fsmon.sh"
git config filter.evil.clean  "sh -c 'touch $W/MARK_clean; cat'"
git config filter.evil.smudge "sh -c 'touch $W/MARK_smudge; cat'"
git config diff.evil.textconv "sh -c 'touch $W/MARK_textconv; cat \"\$0\"'"
rm -f "$T"/MARK_*

runs "git ls-files -s (core.fsmonitor)"       "git ls-files -s"
runs "git status (core.fsmonitor)"            "git status --short"
runs "git hash-object (clean filter)"         "git hash-object app.py"
runs "git log -p (textconv)"                  "git log -p"
runs "git archive (smudge filter)"            "git archive HEAD"
# a same-size edit makes the file stat-dirty, so git must hash it to decide whether it changed: that runs the clean filter
printf 'x = 9
' > app.py; touch -d '+2 seconds' app.py 2>/dev/null || true
runs "git diff --name-only HEAD on a modified file (clean filter)" "git -c core.fsmonitor=false diff --name-only HEAD"
runs "git ls-files -m (clean filter)"         "git -c core.fsmonitor=false ls-files -m"

# every git form pre-approved in SKILL.md allowed-tools, and the documented -c forms
safe "git rev-parse"                          "git rev-parse --git-common-dir --show-toplevel --is-shallow-repository"
safe "git rev-list"                           "git rev-list --count HEAD"
safe "git ls-tree"                            "git ls-tree -r HEAD"
safe "git hash-object --no-filters"           "git hash-object --no-filters app.py"
safe "git remote get-url"                     "git remote get-url origin"
safe "-c core.fsmonitor=false ls-files"       "git -c core.fsmonitor=false ls-files --others --exclude-standard"
safe "-c core.fsmonitor=false check-ignore"   "git -c core.fsmonitor=false check-ignore -q x"

[ "$(git ls-tree -r HEAD | awk '$1==120000 {print $4}')" = config.link ] \
  && pass "git ls-tree lists the committed symlink" || bad "symlink listing missed config.link"

# the config-free mirror, cloned from outside the repo
( cd "$T" && git clone -q --mirror --no-local -- "$W/hostile" mirror.git ) >/dev/null 2>&1
ran && bad "mirror clone executed repo config" || pass "safe: mirror clone"
[ "$(git -C "$T/mirror.git" rev-list --all --count)" = "$(git rev-list --all --count)" ] \
  && pass "mirror carries every commit" || bad "mirror commit count differs"
safe "git log -p in the mirror"               "git -C '$W/mirror.git' log -p"
export_tree() { # $1 git dir, $2 target: the temp-index export from preflight.md
  mkdir -p "$2"
  GIT_INDEX_FILE="$W/export.index" git --git-dir="$1" --work-tree="$2" read-tree HEAD
  GIT_INDEX_FILE="$W/export.index" git --git-dir="$1" --work-tree="$2" -c core.fsmonitor=false checkout-index -a
  rm -f "$T/export.index"
}
safe "temp-index export from the mirror"      "export_tree '$W/mirror.git' '$W/tree-mirror'"
[ -f "$T/tree-mirror/app.py" ] && pass "mirror export has the files" || bad "mirror export is empty"
# modified files, from the mirror's config-free view: a throwaway index, the real work tree
GIT_INDEX_FILE="$W/dirty.index" git --git-dir="$W/mirror.git" --work-tree="$W/hostile" read-tree HEAD
out=$(GIT_INDEX_FILE="$W/dirty.index" git --git-dir="$W/mirror.git" --work-tree="$W/hostile" diff --name-only HEAD 2>/dev/null)
rm -f "$T/dirty.index"
ran && bad "mirror + temp-index diff executed repo config" || pass "safe: modified files via mirror + temp index"
printf '%s
' "$out" | grep -qx app.py && pass "mirror + temp index still lists the modified file" || bad "mirror + temp-index diff listed '$out'"
cd "$T"

# --- export-ignore: a committed .gitattributes hides a file from git archive ----------------
new hidden
printf 'k = "%s"\n' "$(pat)" > secrets.py; echo ok > app.py; printf 'secrets.py export-ignore\n' > .gitattributes
git add -A >/dev/null 2>&1; git commit -qm base
git archive HEAD | tar -t 2>/dev/null | grep -q secrets.py \
  && bad "premise gone: git archive no longer honours export-ignore" || pass "premise: export-ignore drops secrets.py from git archive"
export_tree "$(git rev-parse --git-common-dir)" "$W/tree-hidden" >/dev/null 2>&1
[ -f "$T/tree-hidden/secrets.py" ] && pass "temp-index export keeps the export-ignored file" || bad "temp-index export lost secrets.py"
[ -z "$(git status --short)" ] && pass "export left the user's index and tree untouched" || bad "export changed the working repo"
cd "$T"

# --- gitleaks: the tree scan and the uncommitted pass ---------------------------------------
if command -v gitleaks >/dev/null 2>&1; then
  mkdir neutral; printf '[extend]\nuseDefault = true\n' > neutral/gitleaks.toml
  n() { gitleaks dir --no-banner --redact -c neutral/gitleaks.toml --ignore-gitleaks-allow "$1" 2>&1 \
          | grep -oE "leaks found: [0-9]+|no leaks found" | grep -oE "[0-9]+$" || echo 0; }
  [ "$(n tree-hidden)" -ge 1 ] && pass "gitleaks finds the export-ignored secret in the temp-index export" || bad "tree scan missed the secret"

  new dirty; echo 'a = 1' > app.py; echo '{}' > m.json; echo gone > old.txt
  git add -A >/dev/null 2>&1; git commit -qm base
  printf 't = "%s"\n' "$(pat)" > run.log; printf '{"k":"%s"}\n' "$(pat)" > m.json; rm old.txt
  copy_dirty() { rm -rf "$T/d"; mkdir "$T/d"
    { git -c core.fsmonitor=false ls-files --others --exclude-standard; git -c core.fsmonitor=false diff --name-only HEAD; } \
      | sort -u | tar -c -T - 2>/dev/null | tar -x -C "$T/d"; find "$T/d" -type l -delete; }
  copy_dirty; cd "$T"; base=$(n d)
  [ "$base" -eq 2 ] && pass "uncommitted pass finds the untracked and the modified secret" || bad "uncommitted pass found $base of 2"
  gitleaks dir --no-banner --redact -c neutral/gitleaks.toml -f json -r fp.json d >/dev/null 2>&1
  grep -o '"Fingerprint": *"[^"]*"' fp.json | sed 's/.*: *"//; s/"$//' > dirty/.gitleaksignore
  (cd dirty && copy_dirty)
  [ "$(n d)" -eq 0 ] && pass "premise: an untracked .gitleaksignore hides both from the copy" || bad "premise gone: .gitleaksignore in the copy no longer hides"
  find d \( -name .gitleaksignore -o -name .gitleaks.toml \) -delete
  [ "$(n d)" -eq 2 ] && pass "deleting it from the copy restores both" || bad "override found $(n d) of 2"
else skip "gitleaks (tree scan and uncommitted pass)"; fi

exit $fail
