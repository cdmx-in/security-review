#!/usr/bin/env bash
# Installs the security-audit skills and the verifier agent into ~/.claude
# (or $CLAUDE_CONFIG_DIR when set).
# Usage: ./install.sh [--link] [--force]
#   --link   symlink, so git pull updates the skills
#   --force  replace an existing install; without it an existing one is left alone
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cfg="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
link=0; force=0
for a in "$@"; do
  case "$a" in --link) link=1 ;; --force) force=1 ;; *) echo "unknown option: $a" >&2; exit 2 ;; esac
done

[ -d "$here/plugin/security-audit" ] || { echo "plugin/security-audit/ not found next to this script. Run it from the repo root." >&2; exit 1; }
mkdir -p "$cfg/skills" "$cfg/agents"

put() { # $1 source, $2 target
  if [ -e "$2" ] || [ -L "$2" ]; then
    [ "$force" = 1 ] || { echo "Exists, left alone: $2 (--force replaces it)" >&2; return 0; }
    rm -rf -- "$2"
  fi
  if [ "$link" = 1 ]; then ln -s "$1" "$2"; echo "Linked $2 -> $1"; else cp -r "$1" "$2"; echo "Copied $2"; fi
}

for s in security-audit security-audit-dast security-audit-fix; do put "$here/plugin/$s" "$cfg/skills/$s"; done
put "$here/plugin/agents/security-audit-verifier.md" "$cfg/agents/security-audit-verifier.md"

echo
echo "Installed to $cfg. Restart Claude Code, then run: /security-audit"
echo "Active scanning and fixes are separate, user-only commands: /security-audit-dast <url>, /security-audit-fix"
