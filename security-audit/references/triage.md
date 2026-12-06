# Phase 8 — Triage and verification

Before writing anything, consolidate.

1. **Deduplicate.** The same missing check often appears as a Semgrep hit, a Trivy
   misconfiguration, and a manual finding. Merge into one entry.
2. **Name the boundary.** A finding states who is lower-trust, what input or action they
   control, which control should stop them, and what they get. If you cannot fill all
   four it is not a finding: a missing best practice, a guess about deployment, or
   something only the user can do to themselves goes under Hardening notes, with no
   severity.
3. **Give every survivor one verdict**, after opening the file and reading the code:
   - **confirmed** — traced, reachable, result stated. The only verdict that gets a
     severity (AMBIGUOUS keeps the finder's, marked provisional).
   - **needs_validation** — a specific hypothesis the repo cannot settle: a proxy rule,
     a dashboard setting, whether RLS is on in the live project. Name the one missing
     fact and who can check it. No severity. This is where "RLS is probably on" goes
     instead of being accepted.
   - **rejected** — disproved. Goes under Not findings with the reason.
4. **Severity, confirmed only, by exploitability** rather than scanner label:
   - **Critical** — exploitable now by an unauthenticated remote attacker, or a live
     credential is already public. Data loss or full account takeover.
   - **High** — exploitable by any authenticated user, or reachable with a
     prerequisite that is easy to obtain.
   - **Medium** — needs an unlikely precondition, or the impact is limited.
   - **Low** — a real boundary violation with minimal impact. Hardening without one is
     a note, not a Low.

   High versus Medium: does the result fully defeat an explicit control for an action
   with real consequences, or only weaken it? If you cannot state the concrete damage,
   the severity is lower than it feels. Downgrade anything you could not prove
   reachable, and say why.
5. **Independent re-verification is mandatory for Critical and High**, not a nicety for
   heavy audits. Spawn a subagent per finding to argue the opposite case, and give it
   the code without your conclusion attached so it is not anchored by your framing. Run
   verifiers on the strongest model available to you: this is the step where a weaker
   model's agreeableness costs the most. It answers two failure modes: results are
   non-deterministic (the same code reviewed twice yields different verdicts), and a
   single pass is a sample rather than a result.

   When verifiers disagree, do not discard the finding — report it as **AMBIGUOUS**
   with both arguments and let the user judge. A suppressed critical costs more than a
   false positive.

## Subagent contract

Fresh subagents do the verification here, the Phase 6a route batches, and under `--deep` the second passes. Each gets the code and the question, never your conclusion, and returns **one JSON object per line, no prose**:

```json
{"fp":"A01|src/api/orders.ts|GET /api/orders/:id","v":"confirmed","at":"src/api/orders.ts:42","why":"under 25 words"}
```

`v` is `confirmed`, `needs_validation` or `rejected`; `fp` is the ledger fingerprint (`ledger.md`). Rows deduplicate by `fp`, merge into the ledger without re-reading anything, and cost the parent one line per item. A subagent that returns an essay has spent the context this contract exists to protect: ask again for rows.
