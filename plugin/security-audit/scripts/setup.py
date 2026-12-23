#!/usr/bin/env python3
"""Create $SA (mode 700) and the neutral scanner configs; print SA= and NEUTRAL= lines.

Usage: python -I setup.py     Stdlib only. Safe to re-run.
Scan artifacts can hold cleartext secrets (TruffleHog Raw), so the directory is owner-only.
"""
import os
import sys
import tempfile

sys.stdout.reconfigure(encoding="utf-8")  # -I ignores PYTHONIOENCODING and TEMP can hold a non-cp1252 user name
tmp = os.environ.get("TMPDIR") or os.environ.get("TEMP") or tempfile.gettempdir()
sa = os.path.join(tmp, "security-audit")
neutral = os.path.join(sa, "neutral")
os.makedirs(tmp, exist_ok=True)
for d in (sa, neutral):  # a predictable name in a shared tmp: never write through someone else's directory
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    if os.path.islink(d) or (hasattr(os, "getuid") and os.lstat(d).st_uid != os.getuid()):
        sys.exit(f"setup.py: {d} is a symlink or owned by another user. Remove it, or set TMPDIR to a private directory.")
    os.chmod(d, 0o700)
with open(os.path.join(neutral, "gitleaks.toml"), "w") as f:
    f.write("[extend]\nuseDefault = true\n")
open(os.path.join(neutral, "empty.toml"), "w").close()
for name in ("empty.npmrc", "empty-global.npmrc"):  # npx/npm run from $SA; npm refuses one file for both roles
    open(os.path.join(sa, name), "w").close()
# forward slashes: valid in bash and PowerShell alike, so the lines can be pasted or eval'd
print(f"SA={sa}\nNEUTRAL={neutral}".replace("\\", "/"))
