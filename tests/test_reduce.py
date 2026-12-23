"""reduce.py must never print a secret field and must survive both semgrep error shapes."""
import json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "plugin", "security-audit", "scripts", "reduce.py")
S = "SENTINEL_SECRET_VALUE_123"  # must never appear in any output

CASES = {
    "gitleaks": [{"RuleID": "github-pat", "File": "a.py", "StartLine": 3, "Commit": "abcdef123", "Secret": S, "Match": S, "Line": S}],
    "trufflehog": "\n".join([
        json.dumps({"level": "info-0", "msg": "starting"}),
        json.dumps({"DetectorName": "Github", "Verified": False, "Raw": S, "RawV2": S, "Redacted": S,
                    "SourceMetadata": {"Data": {"Git": {"file": "b.py", "line": 2, "commit": "1234567890"}}}})]),
    "semgrep": {"results": [{"check_id": "r1", "path": "c.go", "start": {"line": 9}, "extra": {"severity": "ERROR", "lines": S, "message": S}}],
                "errors": [{"type": "Timeout", "path": "d.go", "level": "warn", "message": S},
                           {"type": ["PartialParsing", [{"path": "e.go"}]], "path": "e.go", "level": "warn", "message": S}]},
    "bandit": {"results": [{"test_id": "B602", "filename": "f.py", "line_number": 4, "issue_severity": "HIGH", "code": S}]},
    "osv": {"results": [{"source": {"path": "req.txt"}, "packages": [{"package": {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
                                                                     "vulnerabilities": [{"id": "GHSA-x", "details": S}]}]}]},
    "trivy": {"Results": [{"Target": "t", "Secrets": [{"RuleID": "aws", "StartLine": 1, "Severity": "HIGH", "Match": S}]}]},
    "sarif": {"version": "2.1.0", "runs": [{"results": [{"ruleId": "CKV_1", "level": "error", "message": {"text": S},
              "fingerprints": {"v1": S}, "partialFingerprints": {"v1": S},
              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "g.tf"},
                                                  "region": {"startLine": 7, "snippet": {"text": S}}}}]}]}]},
}
EXPECT = {tool: 1 for tool in CASES}
BROKEN = "# scanned nothing: BROKEN, not clean"


def call(*a):
    return subprocess.run([sys.executable, "-I", SCRIPT, *a], capture_output=True, text=True, encoding="utf-8")


def run(*a):
    r = call(*a)
    assert r.returncode == 0, (a, r.stderr)
    return r.stdout


def write(d, name, data):
    p = os.path.join(d, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))
    return p


with tempfile.TemporaryDirectory() as d:
    for tool, data in CASES.items():
        p = write(d, tool + ".json", data)
        out = run(tool, p)
        assert "SENTINEL" not in out, f"{tool} leaked a secret field"
        assert run(tool, p, "--count").strip() == str(EXPECT[tool]), tool
    out = run("semgrep", os.path.join(d, "semgrep.json"))
    assert "Timeout x1" in out and "PartialParsing x1" in out, out
    assert "CKV_1\tg.tf:7\terror" in run("sarif", os.path.join(d, "sarif.json"))

    # an empty or truncated report is BROKEN, never "0 hits": nonzero, one line, no file content
    for tool, data in CASES.items():
        if tool == "trufflehog":
            continue
        for bad in ("", "  \n", json.dumps(data)[:-3]):
            r = call(tool, write(d, "bad.json", bad), "--count")
            assert r.returncode != 0 and not r.stdout, (tool, bad, r.stdout)
            assert len(r.stderr.strip().splitlines()) == 1 and "SENTINEL" not in r.stderr, r.stderr
    assert call("gitleaks", os.path.join(d, "absent.json")).returncode != 0
    assert run("trufflehog", write(d, "empty.json", ""), "--count").strip() == "0"   # no findings, no output
    for bad in (CASES["trufflehog"][:-3], "panic: out of memory"):                   # cut off, or not JSON at all
        r = call("trufflehog", write(d, "bad.json", bad), "--count")
        assert r.returncode != 0 and "SENTINEL" not in r.stderr, (bad, r.stdout, r.stderr)

    # attacker-controlled paths: non-cp1252 text survives a piped stdout, non-printables are made visible
    hit = lambda f: write(d, "path.json", [{"RuleID": "r", "File": f, "StartLine": 1}])
    assert "\u76ee\u5f55/\u015d.py:1" in run("gitleaks", hit("\u76ee\u5f55/\u015d.py"))
    out = run("gitleaks", hit("a\r\x1b[2J\u202e\u200b\tb\n.py\ud800"))
    assert all(c not in out for c in "\r\x1b\u202e\u200b") and r"a\r\x1b[2J\u202e\u200b\tb\n.py\ud800:1" in out, repr(out)
    assert len(run("gitleaks", hit("a" * 500)).splitlines()[1].split("\t")[1]) == 200

    # how much was scanned, and zero of it
    scan = lambda tool, data, *a: run(tool, write(d, "size.json", data), *a)
    assert "scanned 2 files" in scan("semgrep", {"results": [], "paths": {"scanned": ["a", "b"]}})
    assert BROKEN in scan("semgrep", {"results": [], "paths": {"scanned": []}})
    assert "scanned 9 lines" in scan("bandit", {"results": [], "metrics": {"_totals": {"loc": 9}}})
    assert BROKEN in scan("bandit", {"results": [], "metrics": {"_totals": {"loc": 0}}})
    out = scan("trivy", {"SchemaVersion": 2})                 # also what a repo with no lockfile or IaC looks like
    assert "scanned nothing: not assessed" in out and BROKEN not in out, out
    assert BROKEN not in scan("trivy", CASES["trivy"])
    assert BROKEN in scan("sarif", {})
    assert BROKEN not in scan("sarif", {"runs": [{"results": []}]})
    assert BROKEN not in scan("semgrep", {"results": []})                            # the format does not say
    assert scan("trivy", {}, "--count").strip() == "0"
print("reduce.py: ok")
