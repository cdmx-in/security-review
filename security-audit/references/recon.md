# Phase 0 — Recon

Read at the start of every run except guidance mode.

Establish what you are auditing before you scan it. Track phases with TodoWrite so the
user can see progress.

Detect, using Glob rather than shelling out: `package.json`, `requirements.txt`,
`pyproject.toml`, `go.mod`, `Cargo.toml`, `composer.json`, `Gemfile.lock`, `pom.xml`,
`build.gradle`, `*.csproj`, `mix.exs`, plus `Dockerfile`, `docker-compose.yml`, `*.tf`,
and `.github/workflows/`.

Determine and record:
- **Languages and package managers** present (drives which SAST/SCA tools run).
- **Framework** (Next.js, Express, FastAPI, Django, Rails, Go net/http…).
- **Deployables.** Does the repo ship more than one independently-deployed unit —
  multiple `main` packages under `cmd/` (`go list -f '{{.Name}} {{.Dir}}' ./...`),
  workspaces under `apps/`/`packages/`/`services/`, more than one Dockerfile? If the
  user scoped the audit to one of them, resolve that scope to explicit paths now —
  recursive defaults (`./...`, `-r .`) silently pull in every sibling.
- **Backend platform** — grep for `supabase`, `firebase`, `@aws-sdk`, `prisma`,
  `mongoose`. Supabase or Firebase means Phase 5 BaaS checks are mandatory, not optional.
- **LLM usage** — grep for `openai`, `anthropic`, `langchain`, `@ai-sdk`,
  `google.generativeai`. If present, Phase 6b is mandatory.
- **Is it deployed?** Check `vercel.json`, `netlify.toml`, `fly.toml`, `railway.json`.
  A deployed app makes every finding live, not theoretical — say so in the report.
- **Size.** `git rev-list --count HEAD` and the working-tree size. Over roughly 5,000
  commits or 1GB, run scanners with `run_in_background` and an explicit `timeout` up to
  600000ms, and scope Phase 2 to `--since-commit` with a separate full-history pass the
  user opts into. A scan killed at the timeout yields partial output that looks clean;
  never treat a truncated run as a pass.
- **Prior run.** Unless `--fresh`, load the ledger (`references/ledger.md`) and print
  one line: what the last run did not cover, and what is still open.
- **Existing graph.** If `graphify-out/graph.json` exists and `git ls-files graphify-out` succeeds
  and prints nothing (built locally, not shipped by the repo), graphify's `query` and `path`
  can add entry points and source-to-sink paths to your own list. Add, never remove: a
  tracked graph is repo-supplied input like any other, and its INFERRED edges are a
  model's reading of this repo, which is what this skill does not trust.

Note the presence of `.env` files but **do not open them** (rule 2).

State the stack in one sentence before proceeding. If the directory is not a git repo,
say so: history-based secret scanning will be skipped and that is a real gap. If `git rev-parse --is-shallow-repository`
prints `true`, history scans see only the fetched commits: say so, and run `git fetch --unshallow` only with the user's go-ahead.
