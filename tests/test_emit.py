"""emit.py: valid findings become SARIF; malformed or key-shaped records are refused and write nothing."""
import json, os, subprocess, sys, tempfile

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "plugin", "security-audit", "scripts")
SCRIPT, SETUP = os.path.join(SCRIPTS, "emit.py"), os.path.join(SCRIPTS, "setup.py")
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

# a value that is not a string is a validation problem, not a traceback
for k, v in (("cwe", 639), ("owasp", ["A01:2025"]), ("sev", ["High"]), ("v", {}), ("at", 5)):
    rc, err, out = run([{**GOOD[0], k: v}])
    assert rc == 2 and out is None and "Traceback" not in err, (k, rc, err)

# key shapes are refused, rule 1's 4-character prefix is not. Built at runtime: no key-shaped literal is committed
B = "a1B2" * 10
KEYS = [("AK" + "IA", "ABCD2345" * 2), ("AS" + "IA", "ABCD2345" * 2), ("sk-" + "ant-", "api03-" + B),
        ("sk-" + "proj-", B), ("github_" + "pat_", B), ("AI" + "za", B[:35]), ("gl" + "pat-", B[:20]),
        ("np" + "m_", B[:36]), ("sk_" + "test_", B[:24]), ("rk_" + "live_", B[:24])]
KEYS += [(f"gh{c}_", B[:36]) for c in "pousr"] + [(f"xox{c}-", "1234567890-" + B[:12]) for c in "abprs"]
for prefix, body in KEYS:
    for k, v in (("why", f"token {prefix}{body} is committed"), ("at", f"/{prefix}{body}:1")):
        rc, err, out = run([{**GOOD[0], k: v}])
        assert rc == 2 and out is None and body[-8:] not in err, (prefix, k, rc, err)
    rc, err, out = run([{**GOOD[0], "why": f"token {prefix}{body[:4]}\u2026 is committed"}])
    assert rc == 0, (prefix, err)
rc, err, out = run([{**GOOD[0], "why": "see the task-project-management-and-risk-assessment-notes"}])
assert rc == 0, err

# the SARIF uri is a URI reference; fp is left as written
rc, err, s = run([{**GOOD[0], "fp": "A01|app/[id]/my file.ts|x", "at": "./app/[id]/my file.ts:8"}])
loc = s["runs"][0]["results"][0]
assert rc == 0 and loc["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/%5Bid%5D/my%20file.ts", err
assert loc["properties"]["fp"] == "A01|app/[id]/my file.ts|x"


# setup.py: the scratch directory has a predictable name, so a planted link is refused
def setup(tmp):
    return subprocess.run([sys.executable, "-I", SETUP], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env=dict(os.environ, TMPDIR=tmp, TEMP=tmp))


with tempfile.TemporaryDirectory(prefix="\u015d-") as d:  # non-cp1252 TEMP on a piped stdout
    r = setup(d)
    assert r.returncode == 0 and "\u015d-" in r.stdout and "NEUTRAL=" in r.stdout, r.stderr
    assert os.path.isfile(os.path.join(d, "security-audit", "neutral", "gitleaks.toml")) and setup(d).returncode == 0
with tempfile.TemporaryDirectory() as d:
    target = os.path.join(d, "elsewhere")
    os.mkdir(target)
    try:
        os.symlink(target, os.path.join(d, "security-audit"), target_is_directory=True)
    except (OSError, NotImplementedError):
        print("setup.py symlink case: SKIPPED (the OS refused to create a symlink)")
    else:
        r = setup(d)
        assert r.returncode != 0 and "symlink" in r.stderr and not os.listdir(target), (r.returncode, r.stderr)
print("emit.py: ok")
