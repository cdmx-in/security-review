"""Repo lint: version drift, unrouted references, dead anchors, pre-approved tools, verifier preamble sync."""
import glob, json, os, re, sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.chdir(ROOT)
bad = []
read = lambda p: open(p, encoding="utf-8").read()
skills = sorted(glob.glob("plugin/*/SKILL.md"))

# 1. one version everywhere
vers = {p: re.search(r'version: "([^"]+)"', read(p)).group(1) for p in skills}
vers["plugin/.claude-plugin/plugin.json"] = json.loads(read("plugin/.claude-plugin/plugin.json"))["version"]
vers[".claude-plugin/marketplace.json"] = json.loads(read(".claude-plugin/marketplace.json"))["plugins"][0]["version"]
if len(set(vers.values())) != 1:
    bad.append(f"version drift: {vers}")

# 2. every reference file is named by its skill or by a sibling reference
for sk in skills:
    base = os.path.dirname(sk)
    corpus = read(sk) + "".join(read(p) for p in glob.glob(f"{base}/references/*.md"))
    for ref in glob.glob(f"{base}/references/*.md") + glob.glob(f"{base}/scripts/*.py"):
        name = os.path.basename(ref)
        if corpus.count(name) < (2 if ref.endswith(".md") else 1) and name not in read(sk):
            bad.append(f"unrouted: {ref}")

# 3. in-file #anchors resolve (GitHub slug rules)
slug = lambda h: re.sub(r"[^\w\- ]", "", h.strip().lower()).replace(" ", "-")
for p in glob.glob("**/*.md", recursive=True):
    text = read(p)
    heads = {slug(m.group(1)) for m in re.finditer(r"^#{1,6} +(.+?)\s*$", text, re.M)}
    for a in re.findall(r"\]\(#([^)]+)\)", re.sub(r"```.*?```", "", text, flags=re.S)):
        if a not in heads:
            bad.append(f"dead anchor: {p}#{a}")

# 4. the read-only skill never pre-approves exfiltration or edit tools; fix/dast are user-invoked only
front = lambda p: read(p).split("---")[1]
for t in ("WebFetch", "WebSearch", "Edit"):
    if re.search(rf"allowed-tools:.*\b{t}\b", front("plugin/security-audit/SKILL.md")):
        bad.append(f"security-audit pre-approves {t}")
if re.search(r"allowed-tools:.*\bBash\b(?!\()", front("plugin/security-audit/SKILL.md")):
    bad.append("security-audit pre-approves unscoped Bash")
# only git forms that tests/hostile-repo.sh proves cannot run a repo's own config
SAFE_GIT = {"git rev-parse *", "git rev-list *", "git ls-tree *", "git hash-object --no-filters *", "git remote get-url *"}
for g in re.findall(r"Bash\((git [^)]*)\)", front("plugin/security-audit/SKILL.md")):
    if g not in SAFE_GIT:
        bad.append(f"security-audit pre-approves '{g}', which can execute repo config")
for g in re.findall(r"Bash\((python3? [^)]*)\)", front("plugin/security-audit/SKILL.md")):
    if not re.fullmatch(r'python3? -I "\$\{CLAUDE_SKILL_DIR\}/scripts/(reduce|setup|emit)\.py"( \*)?', g):
        bad.append(f"security-audit pre-approves '{g}': only its own helper scripts may be pre-approved")
for p in ("plugin/security-audit-fix/SKILL.md", "plugin/security-audit-dast/SKILL.md"):
    if "disable-model-invocation: true" not in front(p):
        bad.append(f"{p} is model-invocable")

# 5. the plugin agent and the manual-install prompt in triage.md are the same text
preamble = read("plugin/agents/security-audit-verifier.md").split("---", 2)[2].strip()
if preamble not in read("plugin/security-audit/references/triage.md"):
    bad.append("plugin/agents/security-audit-verifier.md differs from the preamble in triage.md")
if not re.search(r"^tools: Read, Grep, Glob$", read("plugin/agents/security-audit-verifier.md"), re.M):
    bad.append("verifier agent tools are not exactly Read, Grep, Glob")

# 6. no floating tags in install commands
for p in glob.glob("plugin/security-audit*/**/*.md", recursive=True):
    for i, line in enumerate(read(p).splitlines(), 1):
        if re.search(r"@latest|(docker run|docker pull)\b.*:latest", line) and "myapp:latest" not in line:
            bad.append(f"floating tag: {p}:{i}")

# 7. the marketplace ships only the plugin directory, never maintainer docs or tests
src = json.loads(read(".claude-plugin/marketplace.json"))["plugins"][0]["source"]
if src in ("./", "."):
    bad.append("marketplace source is the repo root: DISTRIBUTION.md, tests and CI would ship to every install")
elif not os.path.isfile(os.path.join(src, ".claude-plugin", "plugin.json")):
    bad.append(f"marketplace source {src} has no .claude-plugin/plugin.json")
for stray in ("DISTRIBUTION.md", "LAUNCH.md", "WRITEUP.md", "tests"):
    if os.path.exists(os.path.join(src, stray)):
        bad.append(f"{src}/{stray} would ship to every install")

# 8. SKILL.md promises a Contents list in the first 40 lines of every reference over 8 KB
for p in glob.glob("plugin/*/references/*.md"):
    if os.path.getsize(p) > 8192 and not re.search(r"^## Contents\s*$", "\n".join(read(p).splitlines()[:40]), re.M):
        bad.append(f"no '## Contents' in first 40 lines of {p} (over 8 KB)")

# 9. report.md's "OWASP Top 10:2025 coverage" section has a table row for each of A01..A10
sec = re.search(r"^## OWASP Top 10:2025 coverage\s*$(.*?)(?=^## |\Z)", read("plugin/security-audit/references/report.md"), re.M | re.S)
for n in range(1, 11):
    if not sec or not re.search(rf"^\| A{n:02d}:2025 ", sec.group(1), re.M):
        bad.append(f"report.md: no 'A{n:02d}:2025' row in '## OWASP Top 10:2025 coverage'")

print("\n".join(bad) or "lint: ok")
sys.exit(1 if bad else 0)
