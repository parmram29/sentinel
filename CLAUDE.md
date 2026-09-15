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

- 757 tests (some need a database and skip without `DATABASE_URL`).
- Phase 9 (host audit) is complete: facts, posture, packages, the host
  detector (3.19) and the `/api/host/audit` route (7.13). SIEM Phase 1 (log
  ingestion: the syslog receiver and parsers) is in. Phases 10-12 are planned;
  see `docs/RESUME.md` and the task list.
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
  demo, cloud for the 100-case evaluation and batches. The operator's Linux is
  reached via the VPS, usually through their own machine, or Docker.
- The audit ledger (6.10, migration 200) records what the pipeline did, not
  only what it found.
