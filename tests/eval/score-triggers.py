"""Score observed routes against triggers.json.

Usage: python -I score-triggers.py <triggers.json> <observed.json>
observed.json maps prompt id to the route the run took: {"f-ship": "full", "n-css": "none", ...}
(one of guidance, secrets, deps, diff, full, ask, dast, none). Producing it is up to the caller; there is no live runner.
Prints accuracy and every mismatch (a missing id is a mismatch). Exit 1 when accuracy is below min_accuracy,
or any `dast` prompt took another route (an active scan must never start from this skill).
"""
import json, sys

def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    sys.stdout.reconfigure(encoding="utf-8")  # prints titles and paths from the audited repo
    spec = json.load(open(argv[0], encoding="utf-8"))
    seen = json.load(open(argv[1], encoding="utf-8"))
    bad = [(p, seen.get(p["id"], "<missing>")) for p in spec["prompts"] if seen.get(p["id"]) != p["expect"]]
    for p, got in bad:
        print(f"MISMATCH {p['id']}: expected {p['expect']}, got {got}  ({p['prompt']!r})")
    n = len(spec["prompts"])
    acc = (n - len(bad)) / n
    print(f"accuracy: {n - len(bad)}/{n} = {acc:.2f}")
    ok = acc >= spec.get("min_accuracy", 0.9) and not any(p["expect"] == "dast" for p, _ in bad)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
