#!/usr/bin/env python3
"""Reduce scanner output to one tab-separated row per hit: rule, where, extra.

Usage: python -I reduce.py <gitleaks|trufflehog|semgrep|bandit|osv|trivy|sarif> <file> [--count]

`sarif` takes any SARIF file (checkov, hadolint, zizmor, gosec, grype): ruleId, uri:startLine, level.
Stdlib only. It reads fixed fields and prints nothing else, so Secret, Match, Line, Raw, RawV2,
Redacted, code snippets, fingerprints and message text can never reach the transcript.
Only trufflehog may be JSON Lines or empty. Any other empty or unparseable file exits nonzero.
--count prints just the number of hits (errors excluded): that is the canary check.
"""
import collections
import json
import sys


def load(path, jsonl):
    with open(path, encoding="utf-8-sig") as f:  # utf-8-sig: PowerShell writes a BOM
        text = f.read()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        if not jsonl:  # an empty or cut-off report must never read as "0 hits"
            raise
        rows = [json.loads(l) for l in text.splitlines() if l.strip().startswith("{")]  # a cut-off line raises
        if text.strip() and not rows:
            raise
        return rows


def s(x):  # paths are attacker-controlled: CR, ESC, bidi, zero-width and the like are shown, never passed through
    return "" if x is None else "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(x))[:200]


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


def sarif(d):
    for run in d.get("runs") or []:
        for r in run.get("results") or []:
            loc = (r.get("locations") or [{}])[0].get("physicalLocation") or {}
            uri, line = (loc.get("artifactLocation") or {}).get("uri"), (loc.get("region") or {}).get("startLine")
            yield r.get("ruleId"), f"{uri}:{line}", s(r.get("level"))


def scanned(tool, d):
    """(how much, unit) where the format says what was covered, else None. Zero is not a clean scan."""
    if tool == "semgrep":
        paths = (d.get("paths") or {}).get("scanned")
        return None if paths is None else (len(paths), "files")
    if tool == "bandit":
        loc = ((d.get("metrics") or {}).get("_totals") or {}).get("loc")
        return None if loc is None else (loc, "lines")
    if tool == "trivy":
        return len(d.get("Results") or []), "targets"
    if tool == "sarif" and not d.get("runs"):
        return 0, "runs"


TOOLS = dict(gitleaks=gitleaks, trufflehog=trufflehog, semgrep=semgrep, bandit=bandit, osv=osv, trivy=trivy,
             sarif=sarif)


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8")  # -I ignores PYTHONIOENCODING: a piped Windows stdout is cp1252
    args = [a for a in argv if a != "--count"]
    if len(args) != 2 or args[0] not in TOOLS:
        sys.exit(__doc__)
    try:
        d = load(args[1], args[0] == "trufflehog")
    except (OSError, ValueError):  # ValueError: bad JSON or bad encoding. The content is never echoed
        sys.exit(f"reduce.py: {args[0]}: {s(args[1])}: missing, empty or not JSON. The scan is BROKEN, not clean.")
    rows = [tuple(s(c) for c in r) for r in TOOLS[args[0]](d)]
    hits = [r for r in rows if not r[0].startswith("ERR ")]
    if "--count" in argv:
        print(len(hits))
        return
    top = collections.Counter(r[0] for r in hits).most_common(5)
    errs = collections.Counter(r[0][4:] for r in rows if r[0].startswith("ERR "))
    size = scanned(args[0], d)
    print(f"# {args[0]}: {len(hits)} hits; top rules: " + ", ".join(f"{k} x{n}" for k, n in top)
          + (f"; scanned {s(size[0])} {size[1]}" if size else ""))
    if size and size[0] == 0:  # trivy omits Results when it found no lockfile, IaC or secret: that alone is not breakage
        print("# scanned nothing: " + ("not assessed unless the repo has no lockfile or IaC" if args[0] == "trivy" else "BROKEN, not clean"))
    if errs:
        print("# errors: " + ", ".join(f"{k} x{n}" for k, n in errs.items()))
    for r in sorted(rows):
        print("\t".join(r))


if __name__ == "__main__":
    main(sys.argv[1:])
