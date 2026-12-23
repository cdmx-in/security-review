#!/usr/bin/env python3
"""Validate the verified findings and write them as SARIF 2.1.0 next to the markdown report.

Usage: python -I emit.py <findings.json> <out.sarif>

<findings.json> is the array Phase 9 writes beside the report (report.md → Machine-readable output).
Stdlib only. Exits 2 and writes nothing when a record is malformed or any string looks like a
credential: rule 1 applies to this file exactly as it does to the report.
"""
import hashlib
import json
import re
import sys
from urllib.parse import quote

SEV = {"Critical": ("error", "9.5"), "High": ("error", "8.0"), "Medium": ("warning", "5.5"), "Low": ("note", "3.0")}
VERDICTS = {"confirmed", "ambiguous", "needs_validation"}
KEY_SHAPED = re.compile(  # long enough that rule 1's 4-character prefix (sk_live_abcd…, AKIA…) still passes
    r"A[KS]IA[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z_]{36}|github_pat_[0-9A-Za-z_]{22}|\bsk-(?:ant|proj)-[0-9A-Za-z_-]{20}"
    r"|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20}|xox[abprs]-[0-9A-Za-z-]{10}|AIza[0-9A-Za-z_-]{35}|glpat-[0-9A-Za-z_-]{20}"
    r"|npm_[0-9A-Za-z]{36}|-----BEGIN [A-Z ]*PRIVATE KEY")
AT = re.compile(r"^(?P<path>[^:\\]+?):(?P<line>[1-9][0-9]*)$")


def check(i, r):
    """Return a list of problems with record i (empty when it is valid)."""
    e = []
    for k in ("fp", "title", "v", "at", "why"):
        if not isinstance(r.get(k), str) or not r[k].strip():
            e.append(f"#{i}: missing {k}")
    for k in ("sev", "cwe", "owasp"):
        if r.get(k) is not None and not isinstance(r[k], str):
            e.append(f"#{i}: {k} must be a string")
    if e:
        return e  # the checks below assume strings
    if r.get("v") not in VERDICTS:
        e.append(f"#{i}: v must be one of {sorted(VERDICTS)}")
    if r.get("v") == "needs_validation":
        if r.get("sev"):
            e.append(f"#{i}: needs_validation carries no severity")
    elif r.get("sev") not in SEV:
        e.append(f"#{i}: sev must be one of {list(SEV)}")
    m = AT.match(r.get("at") or "")
    if not m or m["path"].startswith(("/", "~")) or ".." in m["path"].split("/") or re.match(r"^[A-Za-z]:", m["path"]):
        got = "" if KEY_SHAPED.search(r["at"]) else f", got {r['at']!r}"  # never echo a key, not even its tail
        e.append(f"#{i}: at must be repo-relative path:line{got}")
    if r.get("cwe") and not re.fullmatch(r"CWE-[0-9]+", r["cwe"]):
        e.append(f"#{i}: cwe must look like CWE-639")
    for k, v in r.items():
        if isinstance(v, str) and KEY_SHAPED.search(v):
            e.append(f"#{i}: {k} contains a key-shaped string (rule 1)")
    return e


def sarif(records):
    rules, results = {}, []
    for r in records:
        rid = r.get("cwe") or "OWASP-" + (r.get("owasp") or r["fp"].split("|")[0]).split(":")[0]
        sev = r.get("sev")
        rules.setdefault(rid, {"id": rid, "name": rid.replace("-", ""), "shortDescription": {"text": r.get("cwe") or r.get("owasp") or rid},
                               "properties": {"security-severity": SEV[sev][1] if sev else "0.0"}})
        path, line = AT.match(r["at"]).group("path", "line")
        results.append({
            "ruleId": rid,
            "level": SEV[sev][0] if sev else "note",
            "message": {"text": f'{r["title"]}: {r["why"]}'},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(path.removeprefix("./"))}, "region": {"startLine": int(line)}}}],
            "partialFingerprints": {"securityAudit/v1": hashlib.sha256(r["fp"].encode()).hexdigest()[:32]},
            "properties": {"fp": r["fp"], "verdict": r["v"], "severity": sev, "owasp": r.get("owasp"), "cwe": r.get("cwe")},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "security-audit", "informationUri": "https://github.com/cdmx-in/security-review",
                                          "rules": list(rules.values())}}, "results": results}]}


def main(argv):
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    with open(argv[0], encoding="utf-8-sig") as f:
        records = json.load(f)
    problems = [] if isinstance(records, list) else ["top level must be an array"]
    for i, r in enumerate(records if isinstance(records, list) else []):
        problems += check(i, r) if isinstance(r, dict) else [f"#{i}: not an object"]
    if problems:
        print("\n".join(problems), file=sys.stderr)
        sys.exit(2)
    doc = sarif(records)  # built before the file is opened: a failure must not leave an empty SARIF behind
    with open(argv[1], "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    sys.stdout.reconfigure(encoding="utf-8")  # -I ignores PYTHONIOENCODING: a piped Windows stdout is cp1252
    print(f"{len(records)} results -> {argv[1]}")


if __name__ == "__main__":
    main(sys.argv[1:])
