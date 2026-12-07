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
}
EXPECT = {"gitleaks": 1, "trufflehog": 1, "semgrep": 1, "bandit": 1, "osv": 1, "trivy": 1}


def run(*a):
    r = subprocess.run([sys.executable, "-I", SCRIPT, *a], capture_output=True, text=True)
    assert r.returncode == 0, (a, r.stderr)
    return r.stdout


with tempfile.TemporaryDirectory() as d:
    for tool, data in CASES.items():
        p = os.path.join(d, tool + ".json")
        with open(p, "w", encoding="utf-8") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))
        out = run(tool, p)
        assert "SENTINEL" not in out, f"{tool} leaked a secret field"
        assert run(tool, p, "--count").strip() == str(EXPECT[tool]), tool
    out = run("semgrep", os.path.join(d, "semgrep.json"))
    assert "Timeout x1" in out and "PartialParsing x1" in out, out
print("reduce.py: ok")
