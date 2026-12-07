#!/usr/bin/env python3
"""Create $SA (mode 700) and the neutral scanner configs; print SA= and NEUTRAL= lines.

Usage: python -I setup.py     Stdlib only. Safe to re-run.
Scan artifacts can hold cleartext secrets (TruffleHog Raw), so the directory is owner-only.
"""
import os
import tempfile

tmp = os.environ.get("TMPDIR") or os.environ.get("TEMP") or tempfile.gettempdir()
sa = os.path.join(tmp, "security-audit")
neutral = os.path.join(sa, "neutral")
os.makedirs(neutral, mode=0o700, exist_ok=True)
os.chmod(sa, 0o700)
with open(os.path.join(neutral, "gitleaks.toml"), "w") as f:
    f.write("[extend]\nuseDefault = true\n")
open(os.path.join(neutral, "empty.toml"), "w").close()
for name in ("empty.npmrc", "empty-global.npmrc"):  # npx/npm run from $SA; npm refuses one file for both roles
    open(os.path.join(sa, name), "w").close()
# forward slashes: valid in bash and PowerShell alike, so the lines can be pasted or eval'd
print(f"SA={sa}\nNEUTRAL={neutral}".replace("\\", "/"))
