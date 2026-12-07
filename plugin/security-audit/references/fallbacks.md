# Fallbacks for a BROKEN or MISS tool

Read only when Phase 1 reports a tool BROKEN or MISS.

## Pinned versions: the one table

Nothing in this skill installs or pulls a floating tag or an unversioned `npx`. A scanner is code that runs against hostile input with your credentials in reach, and
the March 2026 Trivy compromise (CVE-2026-33634) shipped through exactly that gap. Take every
version from here; bump a row only after `tests/suppression-overrides.sh` is green on the new
release (CI runs it weekly against the latest).

Rows with a suppression test are pinned to the version it last passed on; the others to the
release current on 2026-12-07. After any pull or install, run `<tool> --version` and compare: a
wrong tag fails the pull, and a right tag from a compromised registry account is what the check is for.

| Tool | Pin | Docker image | Host install |
|---|---|---|---|
| semgrep | 1.188.0 | `semgrep/semgrep:1.188.0` | `pip install semgrep==1.188.0` |
| gitleaks | 8.30.1 | `ghcr.io/gitleaks/gitleaks:v8.30.1` | `brew install gitleaks`, `winget install Gitleaks.Gitleaks`, or the release binary |
| trufflehog | 3.100.1 | `trufflesecurity/trufflehog:3.100.1` | release binary (`scoop install trufflehog`, `brew install trufflehog`) |
| bandit | 1.9.4 | none: the upstream image is published only as `latest`, so install the pinned wheel inside `python:3.12-slim` (below) | `pip install "bandit[sarif,toml]==1.9.4"` |
| trivy | 0.73.0 (never below 0.70) | `ghcr.io/aquasecurity/trivy:0.73.0` (GHCR only; the v0.69.5 and v0.69.6 images were malicious and the Docker Hub account was locked down) | release binary |
| osv-scanner | 2.4.0 | `ghcr.io/google/osv-scanner:v2.4.0` | `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.4.0` |
| gosec | 2.30.0 | `ghcr.io/securego/gosec:2.30.0` | `go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0` |
| govulncheck | 1.10.0 | n/a | `go install golang.org/x/vuln/cmd/govulncheck@v1.10.0` |
| nuclei | 3.11.1 | `projectdiscovery/nuclei:v3.11.1` | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1` |
| lockfile-lint | 5.1.1 | n/a | `npx` from `$SA` (see `sca-supply-chain.md`) |
| license-checker-rseidelsohn | 5.0.1 | n/a | `npx` from `$SA` |
| promptfoo | 0.127.0 | n/a | `npx` from `$SA` |
| @mdn/mdn-http-observatory | 1.7.2 | n/a | `npx` from `$SA` |
| fix-react2shell-next | 1.1.4 | n/a | `npx`, only on a repo the user confirms is theirs: it rewrites `package.json` |
| snyk-agent-scan | 0.7.2 | n/a | `uvx snyk-agent-scan==0.7.2` |

## Run via Docker: first choice for a BROKEN or MISS tool

Host installs rot (an ancient distro package, a Python packaging conflict) and the official image
sidesteps the toolchain entirely. Phase 1 asks one question covering every tool; then re-run the
canary through the container: an image can be broken too.

| Tool | One-liner |
|---|---|
| semgrep | `docker run --rm -v "$PWD:/src" semgrep/semgrep:1.188.0 semgrep scan --config p/security-audit /src` |
| gitleaks | `docker run --rm -v "$PWD:/repo" ghcr.io/gitleaks/gitleaks:v8.30.1 git /repo` |
| trufflehog | `docker run --rm -v "$PWD:/repo" trufflesecurity/trufflehog:3.100.1 git file:///repo --no-verification` |
| bandit | `docker run --rm -v "$PWD:/src" python:3.12-slim sh -c 'pip install -q "bandit[sarif,toml]==1.9.4" && bandit -r /src'` (pip talks to PyPI; the image tag is a rolling minor, the tool is pinned) |
| trivy | `docker run --rm -v "$PWD:/repo" ghcr.io/aquasecurity/trivy:0.73.0 fs --scanners vuln /repo` |
| osv-scanner | `docker run --rm -v "$PWD:/src" ghcr.io/google/osv-scanner:v2.4.0 scan source -r /src` |
| gosec | `docker run --rm -v "$PWD:/app" -w /app ghcr.io/securego/gosec:2.30.0 ./...` (executes `go list`: only on a repo the user confirms is theirs) |

Mount caveats: history scans (gitleaks `git`, trufflehog `git`) need `.git` inside the
mount — mount the repo root, not a subdirectory. On Windows pass an absolute path
(`-v "C:\repo:/repo"`); `$PWD` under Git Bash mangles the drive prefix. For history scans
mount the repo root and scan `/repo/.git`, and mount `$NEUTRAL` read-only at `/neutral` so the override flags resolve
inside the container. Never mount a `--shared` clone: its alternates point at a host path.

Host install one-liners, if the user prefers them: Install, below.

## Install (only for a MISS the user approved)

Windows first, since that is where this usually runs. Versions are the Pin column above.

```powershell
winget install Gitleaks.Gitleaks      # or: scoop install gitleaks
pip install semgrep==1.188.0           # runs natively on Windows now; no WSL needed
pip install "bandit[sarif,toml]==1.9.4"   # sarif extra is required for -f sarif
scoop install trufflehog               # no winget package; or grab the release binary
go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0   # only for a repo the user confirms is theirs
```

macOS/Linux: `brew install gitleaks trufflehog gosec` and `pip install semgrep==1.188.0`. Brew formulae
do not take a version: run `--version` and compare to the table.

**pip installs land in a `Scripts\` directory that is frequently not on PATH** on
Windows — `pip install semgrep` succeeds, then `semgrep` is "not found" in the same
shell. Do not conclude the install failed or reinstall: `pip show -f semgrep` prints
the real location, `python -m semgrep --version` runs it regardless, and a new shell
picks up PATH edits an installer made.

Everything here is free and account-free. Two network caveats: `semgrep --config p/…`
fetches rules over the network and sends metrics unless you pass `--metrics=off`, and
TruffleHog's verification feature sends found credentials to the provider's live API, which is why
this skill runs it with `--no-verification` unless the user opts in.
