#!/usr/bin/env python3
"""Reduce scanner JSON to one tab-separated row per hit: rule, where, extra.

Usage: python -I reduce.py <gitleaks|trufflehog|semgrep|bandit|osv|trivy> <file> [--count]

Stdlib only. It reads fixed fields and prints nothing else, so Secret, Match, Line,
Raw, RawV2, Redacted, code snippets and message text can never reach the transcript.
--count prints just the number of hits (errors excluded): that is the canary check.
"""
import collections
import json
import sys


def load(path):
    text = open(path, encoding="utf-8-sig").read()  # utf-8-sig: PowerShell writes a BOM
    try:
        return json.loads(text)
    except json.JSONDecodeError:  # JSON Lines (trufflehog)
        return [json.loads(l) for l in text.splitlines() if l.strip().startswith("{")]


def s(x):
    return "" if x is None else str(x).replace("\t", " ").replace("\n", " ")[:200]


def kind(t):  # semgrep errors[].type is "Timeout" or ["PartialParsing", [locations]]
    while isinstance(t, list) and t:
        t = t[0]
    return s(t)


def gitleaks(d):
    for r in d or []:
        yield r.get("RuleID"), f'{r.get("File")}:{r.get("StartLine")}', s(r.get("Commit"))[:7]


def trufflehog(d):
    for r in d if isinstance(d, list) else [d]:
        if not isinstance(r, dict) or "DetectorName" not in r:
            continue  # log lines share the stream
        data = (r.get("SourceMetadata") or {}).get("Data") or {}
        loc = next(iter(data.values()), None) or {}
        state = "verified" if r.get("Verified") else "unverified"
        yield r["DetectorName"], f'{loc.get("file")}:{loc.get("line")}', f'{state} {s(loc.get("commit"))[:7]}'.strip()


def semgrep(d):
    for r in d.get("results", []):
        yield r.get("check_id"), f'{r.get("path")}:{(r.get("start") or {}).get("line")}', s((r.get("extra") or {}).get("severity"))
    for e in d.get("errors", []):
        yield "ERR " + kind(e.get("type")), s(e.get("path")), s(e.get("level"))


def bandit(d):
    for r in d.get("results", []):
        yield r.get("test_id"), f'{r.get("filename")}:{r.get("line_number")}', s(r.get("issue_severity"))


def osv(d):
    for res in d.get("results", []):
        for p in res.get("packages", []):
            pkg = p.get("package") or {}
            for v in p.get("vulnerabilities", []):
                yield v.get("id"), f'{pkg.get("ecosystem")}/{pkg.get("name")}@{pkg.get("version")}', s(res.get("source", {}).get("path"))


def trivy(d):
    for res in d.get("Results", []) or []:
        t = res.get("Target")
        for v in res.get("Vulnerabilities") or []:
            yield v.get("VulnerabilityID"), f'{t}: {v.get("PkgName")}@{v.get("InstalledVersion")}', "fixed " + s(v.get("FixedVersion") or "none")
        for m in res.get("Misconfigurations") or []:
            yield m.get("ID"), f'{t}:{(m.get("CauseMetadata") or {}).get("StartLine")}', s(m.get("Severity"))
        for x in res.get("Secrets") or []:
            yield x.get("RuleID"), f'{t}:{x.get("StartLine")}', s(x.get("Severity"))


TOOLS = dict(gitleaks=gitleaks, trufflehog=trufflehog, semgrep=semgrep, bandit=bandit, osv=osv, trivy=trivy)


def main(argv):
    args = [a for a in argv if a != "--count"]
    if len(args) != 2 or args[0] not in TOOLS:
        sys.exit(__doc__)
    rows = [tuple(s(c) for c in r) for r in TOOLS[args[0]](load(args[1]))]
    hits = [r for r in rows if not r[0].startswith("ERR ")]
    if "--count" in argv:
        print(len(hits))
        return
    top = collections.Counter(r[0] for r in hits).most_common(5)
    errs = collections.Counter(r[0][4:] for r in rows if r[0].startswith("ERR "))
    print(f"# {args[0]}: {len(hits)} hits; top rules: " + ", ".join(f"{k} x{n}" for k, n in top))
    if errs:
        print("# errors: " + ", ".join(f"{k} x{n}" for k, n in errs.items()))
    for r in sorted(rows):
        print("\t".join(r))


if __name__ == "__main__":
    main(sys.argv[1:])
