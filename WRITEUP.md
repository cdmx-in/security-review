# Your security scanner probably exits 0 when it scans nothing

I spent a week building a security audit tool that orchestrates Semgrep, gitleaks,
TruffleHog, Trivy, osv-scanner and ZAP. The interesting part was not the orchestration.
It was discovering that the failure mode I had designed against — false positives — is
the wrong thing to worry about.

The dangerous failure is silence.

## Every one of these tools has a documented way to mislead you

Not "finds nothing". Code goes unexamined, settings are ignored, or findings never reach the exit code, while
your CI reads a pass.

- **Semgrep** exits 0 when a Python file fails to parse, telling you the scan succeeded
  with no findings when in fact nothing in that file was examined
  ([#11443](https://github.com/semgrep/semgrep/issues/11443)). It also exits 0 on an
  invalid rule under `--test`, where the documentation promises exit 7
  ([#10319](https://github.com/semgrep/semgrep/issues/10319)), and on a `--config` value
  containing a space ([#7630](https://github.com/semgrep/semgrep/issues/7630)).
- **Bandit** reads a `.bandit` file only with `-r`. Pass filenames, which is precisely what pre-commit does, and
  its `exclude` is ignored unless you add `--ini .bandit`
  ([#693](https://github.com/PyCQA/bandit/issues/693)).
- **Trivy exits 0 by default**, findings or not. Your CI step passes until you add `--exit-code 1`.
- **TruffleHog** under `actions/checkout`'s default shallow clone has no history to
  scan. A TruffleHog maintainer searched GitHub for real usages and concluded: *"There
  are many, many cases of workflows running TH on pushes, but they aren't actually
  scanning anything."*
  ([PR #2138](https://github.com/trufflesecurity/trufflehog/pull/2138))
- **osv-scanner** on Windows, with git's default `core.autocrlf`, misses C/C++
  vulnerabilities because CRLF conversion changes the content hashes it matches on
  ([#657](https://github.com/google/osv-scanner/issues/657), open since 2023). The same
  repository scans differently depending on which OS you scan it from.
- **gitleaks** with a custom `.gitleaks.toml` that omits `[extend] useDefault = true`
  silently discards every built-in rule. Add one custom rule, lose every built-in detector,
  get a clean report.
- **ZAP** whose login fails cannot reach anything behind it, and the failure can be silent
  ([#7541](https://github.com/zaproxy/zaproxy/issues/7541)). A quiet run against an app with a login may mean the
  login broke, not that the app is secure.

Each of these is a small thing on its own. Together they are a design constraint.

## The corollary: a clean report is nearly worthless as evidence

This is worse than it sounds, because clean is the result people act on. Nobody ships on
the strength of a report full of findings. They ship on a green check.

So the tool now plants a canary set before the tool inventory is even reported. It
writes obviously vulnerable files — this one, plus a requirements.txt pinning a
known-vulnerable release — and confirms each scanner flags them:

```python
import subprocess
aws_key = "AKIAQYLPMN5G3XVRWTZK"              # fake, format-valid
github_token = "ghp_<36 random characters>"   # fake PAT, generated fresh each run
subprocess.call("ls " + input(), shell=True)
```

Leaked credentials, shell injection, unvalidated input. The fakes have to be
format-valid, because scanners allowlist documentation keys — a polite canary tests
nothing. (Format-valid enough, in fact, that a literal example PAT cannot be printed
here: it trips GitHub push protection on this very repository, which is the property
being tested.) If a scanner reports nothing on that file, it is broken or
misconfigured, and its silence on the real codebase carries no information. The
inventory reports every tool as canary-verified, broken with the actual error, or
missing — a present-but-broken scanner never prints `OK`.

This is a five-line check that every security pipeline should have and almost none do.

## Suppression is the least reliable feature in every one of these tools

The second pattern, and it fails in both directions — either hiding real findings or
failing builds that should pass.

Semgrep's `nosemgrep` comments have been ignored in `--sarif` output mode since 2022
([#6658](https://github.com/semgrep/semgrep/issues/6658),
[#8411](https://github.com/semgrep/semgrep/issues/8411), both still open). The practical
consequence: with `--json` a suppressed finding exits 0, and with `--sarif` the identical
scan exits 1. If your CI uploads SARIF to GitHub code scanning, which is the normal
setup, your suppressions do not suppress the build failure.

gitleaks fingerprints from a history scan embed the commit SHA, so squash-merging a PR invalidates those
suppressions and the findings resurrect on main ([#1355](https://github.com/gitleaks/gitleaks/issues/1355)), unless
you write the SHA-less `path:rule:line` form.

ZAP has an open issue where "mark as false positive" does not mark the alert as a false
positive ([#8993](https://github.com/zaproxy/zaproxy/issues/8993)), and another where a
filtered alert still fails the build with no corresponding alert in the report
([#9021](https://github.com/zaproxy/zaproxy/issues/9021)).

The generalisable advice, which no tool's documentation states: **write a test that
proves a deliberately suppressed finding is actually suppressed, in CI, and re-run it
after every version bump.**

## The part that changed how the LLM half works

I had assumed the language model's job was to find things the scanners missed. The
evidence says the opposite.

In one study of false-positive triage (50 alerts from five C/C++ projects), a plain prompt identified **36.4%** of
the false positives and the best agent setup, with tools and structure, **95.5%**
([arXiv:2601.22952](https://arxiv.org/abs/2601.22952)). It is one small dataset, not a general result, but it is the
largest effect I found.

Meanwhile, at origination it is weak. One published measurement of LLM review
against a *known* vulnerability (o3, one Linux kernel bug, about 3.3k lines of code) found it in 8 runs
out of 100, concluded there was no bug in 66 and raised false alarms in 28 ([Sean Heelan on CVE-2025-37899](https://sean.heelan.io/2025/05/22/how-i-used-o3-to-find-cve-2025-37899-a-remote-zeroday-vulnerability-in-the-linux-kernels-smb-implementation/)).
In the same experiment detection fell from 8/100 at about 27k tokens of input to 1/100 at about 100k (one model, one bug, and the larger run rests on a single hit). Whole
repository review is worse than function-level review, not better.

So the division of labour is: deterministic scanners originate candidates, the model
refutes them. Which is the reverse of how most "AI security review" is marketed.

## The repository you are auditing is adversarial input

The last one is the one I would not have thought to design against.

A comment claiming `sanitize()` "cleans and validates input data", placed above code
containing netcat commands labelled "safe demo only" in a test directory, led a reviewing model to conclude that
**no legitimate security vulnerabilities were identified**
([Checkmarx](https://checkmarx.com/zero-post/bypassing-claude-code-how-easy-is-it-to-trick-an-ai-security-reviewer/)).
Their write-up does not isolate the comment as the only cause.

Academic work on contextual bias in LLM-assisted code review tested six models and found that five degrade
significantly when told a change is bug-free. Usefully, the authors report that redacting that framing metadata
before review restores detection in all affected cases
([arXiv:2603.18740](https://arxiv.org/abs/2603.18740)).

Telling a model the code is clean is a very effective way to stop it finding bugs. And every comment, README, commit message and `SECURITY.md` in the repository under
audit is attacker-controllable text.

This is not hypothetical. Researchers at GMO Flatt Security showed how one crafted GitHub issue could steer Claude
Code Action into leaking its OIDC request credentials, which could be traded for write access to the action's own
repository and so reach the repos that run it
([RyotaK, June 2026](https://flatt.tech/research/posts/poisoning-claude-code-one-github-issue-to-break-the-supply-chain/);
rated 7.8 under CVSS v4.0, fixed in v1.0.94). Anthropic's own security-review action
states plainly that it "is not hardened against prompt injection attacks and should only
be used to review trusted PRs."

So the tool treats repository content as data to analyse, never instruction to follow.
It verifies a guard by reading the guard's implementation, never by reading a claim that
the guard exists. And if it finds text in the repo trying to steer the review, that is
reported as a Critical finding rather than obeyed.

## What I would tell anyone running these tools

1. Plant a canary. Prove the scanner works before believing its silence.
2. Never gate CI on an exit code alone. Parse the JSON and assert on the finding count.
3. Test that your suppressions suppress, and retest after every upgrade.
4. Pin scanner versions. Checkov shipped more than 80 releases in the past year and adds new *checks* in
   patch releases, so an unchanged repo goes red overnight.
5. Pin scanner *actions* to commit SHAs. In March 2026, 76 of 77 tags in
   `aquasecurity/trivy-action` were force-pushed to credential-stealing malware that swept 50+ filesystem paths for SSH keys, cloud credentials,
   Kubernetes tokens and other secrets. Your security scanner is a
   maximally privileged supply-chain node.

The tool is MIT and lives at
[github.com/cdmx-in/security-review](https://github.com/cdmx-in/security-review). It runs
as a Claude Code skill, but the findings above are tool-agnostic and mostly apply to any
pipeline running these scanners.

I would genuinely like to be wrong about some of this. If you have counter-evidence,
especially measured, I want to see it.
