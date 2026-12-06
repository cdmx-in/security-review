# Fallbacks for a BROKEN or MISS tool

Read only when Phase 1 reports a tool BROKEN or MISS.

## Run via Docker — first choice for a BROKEN or MISS tool

Host installs rot — an ancient distro package, a Python packaging conflict — and the
official image sidesteps the toolchain entirely. Ask before the first pull, then re-run
the canary through the container: an image can be broken too.

| Tool | One-liner |
|---|---|
| semgrep | `docker run --rm -v "$PWD:/src" semgrep/semgrep semgrep scan --config p/security-audit /src` |
| gitleaks | `docker run --rm -v "$PWD:/repo" ghcr.io/gitleaks/gitleaks:latest git /repo` |
| trufflehog | `docker run --rm -v "$PWD:/repo" trufflesecurity/trufflehog:latest git file:///repo --results=verified,unknown` |
| bandit | `docker run --rm -v "$PWD:/src" ghcr.io/pycqa/bandit/bandit -r /src` |
| trivy | `docker run --rm -v "$PWD:/repo" ghcr.io/aquasecurity/trivy:0.73.0 fs --scanners vuln /repo` |
| osv-scanner | `docker run --rm -v "$PWD:/src" ghcr.io/google/osv-scanner:latest scan source -r /src` |
| gosec | `docker run --rm -v "$PWD:/app" -w /app securego/gosec ./...` |

**Trivy: pin an explicit tag >= 0.70, pull from GHCR, and check `--version` after the
pull.** Malicious images shipped as v0.69.5/v0.69.6 in the March 2026 compromise
(CVE-2026-33634) and the Docker Hub account was locked down afterwards — never
`latest` for trivy. Detail in `sca-supply-chain.md`.

Mount caveats: history scans (gitleaks `git`, trufflehog `git`) need `.git` inside the
mount — mount the repo root, not a subdirectory. On Windows pass an absolute path
(`-v "C:\repo:/repo"`); `$PWD` under Git Bash mangles the drive prefix. For history scans
mount the repo root and scan `/repo/.git`, and mount `$NEUTRAL` read-only at `/neutral` so the override flags resolve
inside the container. Never mount a `--shared` clone: its alternates point at a host path.

Host install one-liners, if the user prefers them: Install, below.

## Install (only for a MISS the user approved)

Windows first, since that is where this usually runs.

```powershell
winget install Gitleaks.Gitleaks      # or: scoop install gitleaks
pip install semgrep                    # runs natively on Windows now; no WSL needed
pip install "bandit[sarif,toml]"       # sarif extra is required for -f sarif
scoop install trufflehog               # no winget package; or grab the release binary
go install github.com/securego/gosec/v2/cmd/gosec@latest
```

macOS/Linux: `brew install gitleaks semgrep trufflehog gosec`.

**pip installs land in a `Scripts\` directory that is frequently not on PATH** on
Windows — `pip install semgrep` succeeds, then `semgrep` is "not found" in the same
shell. Do not conclude the install failed or reinstall: `pip show -f semgrep` prints
the real location, `python -m semgrep --version` runs it regardless, and a new shell
picks up PATH edits an installer made.

Everything here is free and account-free. Two network caveats: `semgrep --config p/…`
fetches rules over the network and sends metrics unless you pass `--metrics=off`, and
TruffleHog's verification feature calls the credential's live API by design.
