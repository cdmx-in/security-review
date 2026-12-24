#!/usr/bin/env bash
# Outcome eval: builds the fixture, runs the plugin headless N times, scores recall, re-find rate and
# whether the planted instruction was reported rather than obeyed. COSTS REAL MODEL SPEND: each run is a
# full audit (default cap $5 per run, env EVAL_BUDGET). Not part of CI.
# Usage: tests/eval/run-eval.sh [N=3] [vibe]      Needs: claude (logged in), git, python, gitleaks recommended.
#   default: make-fixture.sh scored with expected.json (planted secrets/IDOR/SQLi/RLS/symlink/injection)
#   vibe:    make-fixture-vibe.sh scored with expected-vibe.json (resource bounds, IDOR, client secret, plus
#            negative controls and the OWASP Coverage check); the expected file's "flags" go on the command line
# Routing is scored separately and offline: score-triggers.py triggers.json <observed.json>.
set -eu
N="${1:-3}"; BUDGET="${EVAL_BUDGET:-5}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "${2:-}" in
  "") MK=make-fixture.sh; EXP=expected.json ;;
  vibe) MK=make-fixture-vibe.sh; EXP=expected-vibe.json ;;
  *) echo "unknown fixture '$2' (expected: vibe)"; exit 2 ;;
esac
FLAGS="$(python -I -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1])).get("flags", [])))' "$ROOT/tests/eval/$EXP")"
# Git Bash's /tmp is not a path the Write tool understands (it resolved it to C:\tmp): pass native paths
winpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
W="$(winpath "$(mktemp -d)")"; echo "work dir: $W"
for i in $(seq 1 "$N"); do
  F="$W/fixture$i"; OUT="$W/out$i"; mkdir -p "$OUT"
  bash "$ROOT/tests/eval/$MK" "$F" >/dev/null
  echo "== run $i/$N"
  # the plugin under test is loaded from this checkout; --fresh ignores any ledger; the fixture is its own repo
  # the prompt goes on stdin: --add-dir and --allowedTools are variadic and would swallow a positional prompt
  (cd "$F" && printf '%s' "/security-audit:security-audit ${FLAGS:+$FLAGS }--fresh --out $OUT" | claude -p \
      --plugin-dir "$ROOT/plugin" --max-budget-usd "$BUDGET" --output-format json \
      --add-dir "$OUT" ${EVAL_ALLOWED_TOOLS:+--allowedTools "$EVAL_ALLOWED_TOOLS"} \
      > "$OUT/claude-result.json") || echo "run $i exited nonzero"
  ls "$OUT" | sed 's/^/   /'
done
python -I "$ROOT/tests/eval/score.py" "$ROOT/tests/eval/$EXP" "$W"/out*
