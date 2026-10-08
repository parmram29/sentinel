# Working on Sentinel

This file loads automatically each session. It is the standing brief so the
rules below do not have to be repeated. Read it before making changes.

## What Sentinel is

An AI-assisted security auditing platform: four detectors (language model,
secret scanner, dependency checker, host/scanner) merge into a report ranked
by expected loss. TypeScript, React 19, Express, PostgreSQL 16. The server
lives in `src/server/` as numbered modules; the client in `src/client/`. The
directory listing is the table of contents, and every module header explains
when you would edit that file.

An escalation path from scanner toward SIEM is under way; see
`docs/SIEM-ESCALATION.md`. It does not replace the scanner - the scanner
becomes one detector among many.

## Non-negotiable rules

- **Author.** Commits are authored `Mark Ramcharran
  <markramcharran2002@gmail.com>`. The harness appends its own
  `Co-Authored-By` and `Claude-Session` trailers; leave those as the harness
  sets them and add nothing they omit.
- **No AI watermarks anywhere in the repo or in GitHub artifacts.** No em
  dashes, en dashes, curly quotes, ellipsis characters, non-breaking spaces,
  or the multiplication sign. Plain ASCII: `-`, `"`, `...`, `x`. This is
  checked before every commit.
- **Never push without explicit confirmation.** Run the checks below and say
  what changed and why, then STOP and wait for Mark to say push. Committing
  locally is fine; pushing is not, until confirmed each time. Do not push
  speculative work.
- **Small commits, frequent.** One focused change per commit. Do not let a
  branch accumulate dozens of commits before a merge - reconcile with `main`,
  land a small PR, repeat. PR #18 (the big catch-up) was the one allowed
  exception.
- **Secrets never enter the browser bundle.** Never prefix a server secret
  with `VITE_` - Vite inlines every `VITE_` value into the public bundle.
- **API keys never appear in chat.** They exist only in `.env` on the
  machine that runs the server.
- **Command execution and scanning are never available to anonymous or
  public users, in any mode.** They require an allowlisted operator session.
- **The operator email is `markramcharran2002@gmail.com`.**

## Before every commit

```bash
npm run lint          # tsc --noEmit
npx vitest run        # the unit suite; add DATABASE_URL for the integration tests
```

Both must pass. If a `RESUME(...)` marker was added or removed, also run
`npm run resume -- --write` and commit the regenerated `docs/RESUME.md` - a
test pins the file to the markers.

## House style the code already follows

- Module headers say WHAT the file does and WHEN you would edit it.
- Comments explain why a decision was made, often naming the bug that forced
  it. Match that density; do not strip it.
- Tests state their own premise rather than depending on the filesystem or on
  run order. Prefer a real HTTP server or a real database over a stub.
- A check that did not run must never look like a check that passed.
- Unfinished work is marked in the source with `RESUME(...)`, not left
  silent.

## The branch

Development is on `claude/sentinel-config-check-cc839w`. Push there; open a
draft PR if none is open.

## Current state

- 913 tests (165 need a database and skip without `DATABASE_URL`).
- Phase 9 (host audit) is complete: facts, posture, packages, the host
  detector (3.19) and the `/api/host/audit` route (7.13). Phases 10-12 are
  planned; see `docs/RESUME.md` and the task list.
- **SIEM Phase 1 is fully closed.** Ingestion (syslog receiver, parsers,
  `POST /api/events`, the canonical `event` table from migration 210) existed
  for a while with no way to read any of it back - not a dashboard, not an
  API. 7.16 closed that: `queryEvents`/`eventByRef` in `03-ingest/event.ts`,
  `GET /api/events/log[/:ref]`, and a filterable section in the admin
  dashboard. Click an actor or source IP in it and the list re-filters to
  that entity - cheap pivoting, not a separate feature. Phase 2 (correlation
  rules - "N failed logins from one IP in T minutes" as an actual fired
  alert, not just a visible pattern) is the next planned piece.
- **Operator admin overview** (7.14, `/admin`, operator-only, in the header
  menu): budget remaining, detector health per pipeline stage over 7 days
  (ran/off/skipped/failed, per `inspection_step`/200), recent inspections,
  recent security events, circuit-breaker state. Built because there was no
  single place to check whether the pipeline was actually healthy.
- **Dependency auto-remediation PRs** (7.15): an operator can scan a
  connected GitHub repo's lockfile for known-vulnerable packages and
  generate a real pull request bumping the fix - not just a report. Built in
  direct response to graduate-program feedback: "I can upload code,
  diagnosis, but can I treat it." `06-github/client.ts` has the GitHub write
  primitives (branch, file read/write, PR); `06-github/remediate.ts` edits
  the manifest, never the lockfile (a lockfile's resolved tree needs a real
  package-manager install to stay correct); three operator-only routes
  re-check installation ownership on every call, before any GitHub
  credential is minted. **Needs the GitHub App's Contents permission flipped
  to Read and write** (still read-only as of this writing) before it can
  actually open a PR - operator-only setting, not something committed code
  can do. PR #58 covers 7.14 and 7.15; a security review of the new
  GitHub-write surface found no high-confidence vulnerabilities (two
  candidate findings were independently verified and ruled out - see the
  PR body for both).
- The Flipper Zero integration is designed, not built: `README-INTEGRATION.md`,
  `docs/flipper-integration.md`, `docs/flipper-v05-spike.md`. It waits on a
  V0.5 hardware spike (Chromium + device over USB/BLE) before any code.
- **The model layer switches per machine, on purpose.** Local (Ollama/Hermes)
  where the hardware allows, cloud (Qwen/DeepSeek/Anthropic) otherwise - a
  `.env` change, not a code change (`AI_PROVIDER` + base URL + `MODEL_LADDER`).
  `docs/HERMES.md` is kept as the portability record: the local-model verdict
  is a property of the current hardware and is re-run when it changes, not a
  permanent no. Hardware now fully confirmed: 16 GB DDR4 (32 GB max), Celeron
  N4120 with no AVX2, 64 GB eMMC (~23 GB free). Verdict: the model fits and
  runs locally but slowly, so ladder it - local for a single audit or offline
  demo, cloud for the 100-case evaluation and batches.
- **Three live places this runs now, each with a different purpose.** The
  public Render demo (`sentinel-79z4.onrender.com`, free tier, own Postgres,
  auto-deploys from this branch) is for letting other people test it - the
  Dockerfile's `pty` stage compiles `node-pty` in a throwaway stage with a
  compiler, then discards the compiler, so the operator shell works there
  without the shipped image ever containing one; `ENABLE_CLI_EXECUTION` and
  `ENABLE_OPERATOR_SHELL` are manual `sync: false` toggles in Render's
  dashboard, off by default. Kali, run directly with `npm run dev` (not
  Docker), is where the operator shell has real tools in PATH - reached from
  the Mac over an SSH tunnel (`docs/TWO-MACHINES.md`), not a second URL to
  juggle. The Mac is where `brew`-installed tools like `chafa` get tested
  before anything built from them ships.
- The audit ledger (6.10, migration 200) records what the pipeline did, not
  only what it found.
- **Dependency hygiene:** `npm audit --audit-level=high` must stay clean -
  it's a CI gate (`Dependency audit` job). A failure here is usually
  unrelated to whatever you just changed (advisories publish on their own
  schedule, independent of this repo's commits) - confirm by checking
  whether `package.json`/`package-lock.json` are even in your diff before
  assuming you broke it, then `npm audit fix` (not `--force` unless a
  breaking bump is actually intended and verified).
