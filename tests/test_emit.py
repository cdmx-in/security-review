"""emit.py: valid findings become SARIF; malformed or key-shaped records are refused and write nothing."""
import json, os, subprocess, sys, tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plugin", "security-audit", "scripts", "emit.py")
GOOD = [
    {"fp": "A01|src/api/orders.js|GET /api/orders/:id", "title": "Order read has no owner check", "v": "confirmed", "sev": "High",
     "at": "src/api/orders.js:5", "cwe": "CWE-639", "owasp": "A01:2025", "why": "any logged-in user reads any order by id"},
    {"fp": "A01|supabase/migrations/001.sql|table notes", "title": "RLS not enabled", "v": "needs_validation",
     "at": "supabase/migrations/001.sql:1", "why": "live project setting not visible in the repo"},
]


def run(records):
    with tempfile.TemporaryDirectory() as d:
        src, out = os.path.join(d, "f.json"), os.path.join(d, "o.sarif")
        with open(src, "w") as f:
            json.dump(records, f)
        r = subprocess.run([sys.executable, "-I", SCRIPT, src, out], capture_output=True, text=True)
        return r.returncode, r.stderr, (json.load(open(out)) if os.path.exists(out) else None)


rc, err, s = run(GOOD)
assert rc == 0, err
res = s["runs"][0]["results"]
assert s["version"] == "2.1.0" and len(res) == 2
assert res[0]["level"] == "error" and res[0]["ruleId"] == "CWE-639"
assert res[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 5
assert res[1]["level"] == "note" and res[1]["properties"]["verdict"] == "needs_validation"
assert len(res[0]["partialFingerprints"]["securityAudit/v1"]) == 32

bad = {
    "key-shaped": [{**GOOD[0], "why": "token ghp_" + "a1B2" * 9 + " is committed"}],
    "absolute path": [{**GOOD[0], "at": "/etc/passwd:1"}],
    "windows drive": [{**GOOD[0], "at": "C:/Users/x/.aws/credentials:1"}],
    "traversal": [{**GOOD[0], "at": "../../outside:3"}],
    "no line": [{**GOOD[0], "at": "src/a.js"}],
    "bad severity": [{**GOOD[0], "sev": "Severe"}],
    "severity on needs_validation": [{**GOOD[1], "sev": "High"}],
    "confirmed without severity": [{k: v for k, v in GOOD[0].items() if k != "sev"}],
    "bad cwe": [{**GOOD[0], "cwe": "639"}],
}
for name, recs in bad.items():
    rc, err, out = run(recs)
    assert rc == 2 and out is None, f"{name}: rc={rc} wrote={out is not None}"
print("emit.py: ok")
