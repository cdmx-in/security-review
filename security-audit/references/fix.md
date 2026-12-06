# Phase 10 — Fix (`--fix`, only after a report exists)

Fix in severity order, one finding per commit. For each:
1. State the finding and the intended change before editing.
2. Make the smallest change that closes the vulnerability at its root. If several
   routes share a missing check, fix the shared middleware, not each caller.
3. Verify the fix **and** the build. Re-run the specific scanner that found it, or
   write one focused test — then run the project's build/typecheck (and its test suite
   when one exists and is fast). A dependency or framework bump can clear the CVE and
   break the app, and a re-scan cannot see that; the fix is not done until both pass.
   Building and testing executes the project's code, so confirm with the user that the
   repo is theirs before the first run.
4. Commit with a plain message: `fix(security): enforce owner check on /api/orders/:id`.
   **No co-author trailer, no generated-with line.**

Rule 8 applies: no rotation or history rewrite without explicit confirmation for that action.
`references/credential-rotation.md` has the per-provider procedure to hand the user.

Some findings are not yours to fix: a leaked key needs rotation in a provider console,
and RLS policies need review against intended access rules. Say so and stop.
