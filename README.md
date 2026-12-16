## Copyright

Copyright (c) 2026 Parmanand Ramcharran. All rights reserved.

This code is provided for viewing purposes only. No part of this project may be copied, modified, distributed, or used without written permission from the author.



# Sentinel

**Live demo:** [sentinel-79z4.onrender.com](https://sentinel-79z4.onrender.com) - try it with nothing installed.

[![CI](https://github.com/parmram29/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/parmram29/sentinel/actions/workflows/ci.yml)

AI-assisted security auditing for source code, configuration files, and live URLs. Paste a payload, upload a folder, or point it at a URL, and Sentinel returns a structured findings report - severity, affected code, remediation steps, and an exportable management summary.

Built with React + Vite on the front end and an Express server that talks to Qwen or Claude, with PostgreSQL holding accounts, sessions, findings and the spend ledger.

**New here? Start with [docs/OPERATOR.md](docs/OPERATOR.md)** - install, run, operate and demonstrate, in the order you need it.

## Features

- **Payload audit** - paste source, IaC, configs, or logs; or upload whole folders (junk files filtered automatically)
- **URL scan** - fetches a page's HTML and inline/external JavaScript for analysis, with SSRF protections
- **CLI runner** *(opt-in)* - runs allowlisted security scanners such as `npm audit`, `semgrep`, and `trivy`
- **Audit history** - every report persisted in PostgreSQL with its real cost, full-text searchable, exportable
- **Built-in defenses** - IP reputation and auto-blocking, honeypot paths, rate limiting, a circuit breaker for API degradation, and a structured SIEM event feed

## Requirements

- Node.js 20 or newer
- PostgreSQL 16 (accounts, sessions, findings and the budget ledger live there)
- An [Alibaba Model Studio key](https://www.alibabacloud.com/help/en/model-studio/get-api-key) (default) or an [Anthropic API key](https://console.anthropic.com)

## Setup

```bash
git clone https://github.com/parmram29/sentinel.git
cd sentinel
npm install
cp .env.example .env
```

Fill in `.env` - every variable is documented in `.env.example`. The five required ones:

| Variable | Where to find it |
| --- | --- |
| `DATABASE_URL` | your PostgreSQL, e.g. `postgres://sentinel:pw@localhost:5432/sentinel_dev` |
| `QWEN_API_KEY` | Model Studio console -> API Key (or `ANTHROPIC_API_KEY` if using Claude) |
| `SESSION_SECRET` | generate one: `openssl rand -hex 32` |
| `ALLOWED_OPERATORS` | your email address |

Then apply the schema and create an account:

```bash
npm run migrate
npm run analyst -- --create you@example.com --duty operator
```

**There is no signup endpoint**, by design. Open signup plus "any valid session is an operator" was the remote code execution path this project was started to fix. Creating an account needs shell access to the machine, so there is nothing left to escalate to.

The email must appear in `ALLOWED_OPERATORS` as well - authentication proves who you are, the allowlist decides what you may do.

Check the whole configuration before starting:

```bash
npm run doctor
```

## Choosing the AI backend

Sentinel can run audits through **Claude** (Anthropic) or **Qwen** (Alibaba Model Studio), selected with one variable:

```
AI_PROVIDER=qwen        # default - needs QWEN_API_KEY
AI_PROVIDER=anthropic   # needs ANTHROPIC_API_KEY
```

At least one provider key is required. The ladder below can span both, so a key you are not using as primary is still worth setting. The audit is a single structured-output call, so switching providers changes no application behaviour - the report format, the security middleware, and the demo budget all work the same either way.

**Why Qwen:** it's roughly 5-10x cheaper per audit than Claude and new Model Studio accounts get a one-time free token allowance, so it's the cheaper way to keep a public demo running. Qwen is reached through its OpenAI-compatible endpoint, which supports the forced function call the audit depends on.

**Pick the region deliberately.** `QWEN_BASE_URL` must match the region your API key belongs to, or a valid key still fails to authenticate. Model names follow from it automatically - the US region requires `-us` suffixed models, and that is derived from the URL rather than being another thing to configure.

| Region | `QWEN_BASE_URL` | Notes |
| --- | --- | --- |
| Singapore / International | `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` | Default. The only region with the new-account free token quota |
| US (Virginia) | `https://dashscope-us.aliyuncs.com/compatible-mode/v1` | Keeps inference in the US; uses `-us` models |
| Beijing / China | `https://dashscope.aliyuncs.com/compatible-mode/v1` | |


### The model ladder

Operator audits pick the cheapest model that suits the payload. Capability requirements do not scale linearly with input - a 2 KB file and a 20 KB file are both small next to a 200 KB one - so tiers are spaced by **orders of magnitude**:

```
tier = floor(log10(chars / LADDER_BASE_CHARS))
```

The default ladder is a **single tier, `qwen-plus`** (`LADDER_BASE_CHARS=2000`), so every file gets the same model. `qwen-flash`, the old tier 0, measured only ~54% precision on the 100-case corpus - a coin flip that read shallow on the small files most repos are made of - so `qwen-plus` is the floor worth shipping analysis on. Give the ladder more than one tier to grade by size again, e.g. `MODEL_LADDER=qwen-plus,qwen-max`:

| Payload | Model |
| --- | --- |
| under 20,000 chars | `qwen-plus` |
| over 20,000 chars | `qwen-max` |

**The ladder is Qwen-only by default.** Claude Opus is roughly 100x `qwen-flash`'s input rate and 60x its output rate, so a single large file on Opus costs more than auditing an entire repo on Qwen. Append `claude-opus-4-6` to `MODEL_LADDER` (and set `ANTHROPIC_API_KEY`) only if a payload genuinely warrants it.

When you *do* run a multi-tier ladder, the cheaper tier deliberately handles the *smallest* files, which is counterintuitive but correct: every audit emits a full report, so output tokens are near-fixed per call regardless of input size. Total cost is therefore driven by **number of calls**, and small files are the majority of them. Putting the expensive model on small files would put it on most of your bill.

A tier whose provider has no API key is dropped automatically.

### What it costs to run

At Singapore rates (`qwen-flash` $0.05/M in, $0.40/M out; `qwen-plus` $0.40/M in, $1.20/M out), **$10/month** buys roughly:

| | Worst case (report hits the cap) | Typical (~3k-token report) |
| --- | --- | --- |
| Small files (5k chars) | ~1,500/mo | ~7,900/mo |
| Medium files (50k chars) | ~400/mo | ~1,070/mo |
| Whole-repo runs (40 files) | ~26/mo | ~83/mo |

Output tokens dominate, so `AUDIT_MAX_TOKENS` is the strongest lever: halving it from 16,000 to 8,000 nearly doubles worst-case throughput and changes nothing when reports come in short.

Public demo traffic ignores the ladder and is pinned to `PUBLIC_MODEL`: its budget is shared, and a visitor should never be able to escalate onto a costlier model.

### Who can see cost

Model names, token rates, budgets, and spend are **served only to accounts on `ALLOWED_OPERATORS`**. Everyone else - including signed-in non-operators - gets a plain file count with no pricing anywhere in the UI, and no cost headers on audit responses. Operating detail is not something a public demo should publish.

Override individual models with `PUBLIC_MODEL` / `AUDIT_MODEL` if you want something other than the ladder's choice.

## Public demo mode

To let people try Sentinel without creating an account - a portfolio link, or sending it to someone before an interview - set:

```
PUBLIC_DEMO=true
```

Anonymous visitors can then run audits and URL scans. **Command execution is never public**, in any mode: it runs programs on the host, so it always requires a signed-in operator from `ALLOWED_OPERATORS`. The CLI tab is hidden from visitors entirely.

### Controlling what it costs you

Public traffic spends real money on every request, so it is bounded by a daily dollar budget rather than a request count. Spend is measured from the token usage the API actually reports, and a request is refused up front if its worst case would exceed what remains. The budget resets daily.

| Variable | Default | What it does |
| --- | --- | --- |
| `PUBLIC_DAILY_BUDGET_USD` | `1.00` | Hard ceiling on anonymous spend per day |
| `PUBLIC_MAX_PAYLOAD` | `50000` | Characters accepted per audit (~4 chars per token) |
| `PUBLIC_MAX_TOKENS` | `4000` | Cap on response length |
| `PUBLIC_MODEL` | `qwen-flash` | Model for public traffic - the cheapest tier |

At the defaults a single audit costs roughly $0.01-$0.03, so $1.00 covers somewhere around 30-100 audits per day. Raise the caps for a richer demo, lower them to stretch the budget further. Signed-in operators are unaffected: they get the full operator payload limit (`MAX_PAYLOAD`, 5,000,000 characters by default, enough for multi-megabyte files) and the model ladder.

When the budget runs out, visitors get a clear "try again tomorrow" message rather than an error, and the exhaustion is recorded in the SIEM feed.

## Running

```bash
# Development - hot reload
npm run dev

# Production - serves the prebuilt bundle
npm run build
npm start
```

Both serve on `http://localhost:3000` (override with `PORT`).

Create your account through the app's signup screen, then confirm the same email appears in `ALLOWED_OPERATORS`.

## Deploying

Sentinel is a long-running Express process, so it needs a host that supports one - Railway, Render, Fly.io, or any VPS. It does not fit serverless platforms like Vercel without rework, because the rate limiter, IP blocklist, and SIEM feed all keep state in memory.

For any deployment:

1. Build command: `npm install && npm run build`
2. Start command: `npm start`
3. Set every required variable from `.env.example` in the host's environment settings
4. Set `NODE_ENV=production` - this serves the built bundle and tightens the Content-Security-Policy
5. Set `ALLOWED_ORIGIN` to your public URL so CORS accepts it
6. Set `TRUST_PROXY_HOPS` to the number of proxies in front of the app (most platforms: `1`)

To share a local instance without deploying, a tunnel works well:

```bash
cloudflared tunnel --url http://localhost:3000
```

The tunnel counts as a proxy hop, so set `TRUST_PROXY_HOPS=1` while using one, and back to `0` when serving localhost directly. Add the printed `https://....trycloudflare.com` origin to `ALLOWED_ORIGIN` so CORS accepts it.

## Showing this to someone

Sentinel runs locally rather than as a hosted service - deliberately, since it
holds provider credentials, can execute commands on its host, and fetches
arbitrary URLs. A permanently-hosted instance running the restricted demo
profile is live at **[sentinel-79z4.onrender.com](https://sentinel-79z4.onrender.com)**
for exactly that reason. See **[docs/DEMO-ACCESS.md](docs/DEMO-ACCESS.md)** for
that profile (public audits, execution disabled, budgets capped) and the three
access routes for anything beyond it: screen share, a temporary tunnelled URL,
or source review.

## Troubleshooting

**An audit that fails now says why.** Signed-in operators get the provider's
actual reason and a request ID in the UI - a rejected key, a region mismatch, an
unrecognised model name, a content-filter refusal, exhausted quota, a truncated
report, or an unreachable provider each read differently. Anonymous demo
visitors still get a generic message, since they can change none of those
settings and the provider's wording is operating detail.

If it fails before you can act on that, run the preflight check:

```bash
npm run doctor
```

It reports which variables the server actually sees (keys masked), then makes
**two** kinds of real provider call: a trivial forced function call that proves
the key, the region, and the endpoint; and then the actual audit request - real
system prompt, real nested response schema, real `AUDIT_MAX_TOKENS` - once for
**every tier in the ladder**. The ladder picks by payload size, so a project of
small files can pass for weeks on `qwen-flash` and fail the first time someone
audits a 20 KB file on `qwen-plus`, a tier nothing had ever exercised. The second call matters because the first one passing
proves less than it looks like it does: a provider can accept a two-property
ping schema and reject a nested one, so a green preflight could sit alongside an
audit that failed every time.

**Forced function calling is not required.** If a provider rejects the audit's
tool schema, or accepts it and answers in prose anyway, the server retries the
same model in plain JSON mode and parses the report from the response. The audit
succeeds on the fallback path; `X-Audit-Path: json` on the response and a line in
the server log say it happened. Key, model-name, quota, and network failures are
never retried - asking differently cannot fix those.

### Blank page in Safari, "An SSL error has occurred"

Safari force-upgrading `http://localhost:3000` to `https://`. If an earlier
build sent an HSTS header over plain HTTP, Safari recorded it for `localhost`
and will keep upgrading for **two years** - surviving rebuilds, restarts and
cache clears.

Two fixes:

```bash
http://127.0.0.1:3000     # different host, no HSTS entry - works immediately
```

To clear the entry properly: quit Safari, then

```bash
rm ~/Library/Cookies/HSTS.plist
```

and reopen it. (This clears HSTS for every site, which is harmless - real
HTTPS sites re-send the header on your next visit.)

Current versions never send HSTS or `upgrade-insecure-requests` over a
non-HTTPS connection, so this cannot recur.

### "Nothing I change takes effect"

Two causes, both of which make a fix you already applied look like it failed:

**A Sentinel is still running from an earlier session.** It holds port 3000 and
serves the code and the `.env` it read when *it* started, so the browser keeps
talking to the old one while your new process dies on `EADDRINUSE`. Every audit
then fails for a reason that was fixed hours ago. The server now says this
outright instead of printing a stack trace. To clear it:

```bash
lsof -ti tcp:3000 | xargs kill -9      # macOS / Linux
npm start
```

The giveaway in the logs is a provider or model you no longer have configured -
an old process cannot see a `.env` edited after it booted.

**You edited `.env.example` instead of `.env`.** Only `.env` is read.

## Tests

```bash
npm test
```

150 tests, all of them over **pure** logic - no network, no database, no
Express. That is a consequence of the module layout rather than a coincidence:
this logic used to live inside two files of 1,988 and 1,146 lines, where it
could not be reached.

What is covered, and why those things:

| Area | Why it is tested |
| --- | --- |
| SSRF address classification | 14 blocked ranges and 8 public ones, including the boundaries either side of each private range |
| Command allowlist | Every shell-injection shape that defeated the original `startsWith` check |
| Error classification | That each provider failure is named correctly, and that **only** a rejected request shape is retried |
| Cost estimator | Boundary behaviour, and that a real cost can never exceed the estimate that admitted it |
| Upload filter | That `.env`, key material and binaries are excluded - **and that ordinary source is not** |
| Startup | That importing a module cannot exit the process or build a client |

The false-positive cases matter as much as the true positives. A filter that
rejects everything is broken, not secure, so roughly a third of the assertions
check that legitimate input still passes.

## Continuous integration

Every push to `main` and every pull request runs
[`.github/workflows/ci.yml`](.github/workflows/ci.yml):

| Job | Does |
| --- | --- |
| **Verify** (Node 20 and 22) | `npm ci`, type-check, test, build |
| **Dependency audit** | `npm audit --audit-level=high` |

Node 20 is the floor declared in `engines`, so it has to work; 22 is what most
people actually run. `fail-fast` is off, because knowing whether a break is
version-specific is most of the diagnosis.

**CI needs no secrets.** The build succeeds with no provider key and no
database - integration tests skip themselves when `DATABASE_URL` is unset, and
a bundle built without client configuration renders an explanatory
screen at runtime rather than failing to compile - and nothing in CI calls an AI
provider. A pipeline that needs credentials to tell you whether the code is
sound is a pipeline you cannot run from a fork.

The browser suite is deliberately **not** in CI. It needs a mock provider, a
built bundle and a real Chromium, and a flaky job is worse than no job - people
learn to ignore red. It stays a local pre-release check.

## Security notes

- **Access is allowlist-based.** A session proves who you are, not that you are permitted. `ALLOWED_OPERATORS` is the actual authorization boundary, and accounts are created from the shell rather than by signing up.
- **Command execution is off by default.** `/api/execute` runs allowlisted scanners on the host and only responds when `ENABLE_CLI_EXECUTION=true`. Commands run without a shell and reject shell metacharacters. Leave it disabled unless you need it.
- **Never prefix a secret with `VITE_`.** Vite inlines every `VITE_*` variable into the public client bundle. Only values that are safe to publish belong there.
- **The SIEM feed at `/api/security/events`** is gated by `SIEM_PASSPHRASE` (a server-only variable, sent via the `X-Sentinel-Passphrase` header).
- **URL scanning resolves DNS and validates every redirect hop** against private, loopback, link-local, and cloud-metadata ranges.

## Documentation

| Document | For |
| --- | --- |
| **[docs/OPERATOR.md](docs/OPERATOR.md)** | **install, run, operate, demonstrate - start here** |
| [docs/TWO-MACHINES.md](docs/TWO-MACHINES.md) | running it on one machine and using it from another |
| [docs/SCANNING.md](docs/SCANNING.md) | nmap and nikto, and the legal boundary around them |
| [docs/TESTING.md](docs/TESTING.md) | the four levels of testing, cheapest first |
| [docs/MATHS.md](docs/MATHS.md) | Wilson intervals, expected loss, CVSS, the knapsack |
| [docs/PORTABILITY.md](docs/PORTABILITY.md) | moving between machines, changing model or provider |
| [docs/HERMES.md](docs/HERMES.md) | planned: running an open-weights model locally, and measuring it |
| [docs/CORROBORATION.md](docs/CORROBORATION.md) | planned: when two detectors agree, and the independence trap |
| [docs/DEPLOY.md](docs/DEPLOY.md) | the container stack and the production runbook |
| [docs/COST-MODEL.md](docs/COST-MODEL.md) | what an audit costs and why |
| [docs/RESUME.md](docs/RESUME.md) | what is unfinished, generated from markers in the code |

## Project layout

The two big files are split into numbered modules, so the directory listing is
the table of contents and the number tells you where a file sits in the
dependency order. **Layer N may import from 1..N, never from N+1.**

```
server.ts                 35 lines: build the app, listen

src/server/               THE BACK END  - see src/server/README.md
  01-config/              settings, limits, model names and prices
  02-observability/       the SIEM event log
  03-security/            reputation, SSRF, allowlists, honeypots, breaker
  04-http/                request identity, guards, rate limit, headers, CORS
  05-auth/                who you are, and what you may do
  06-ai/                  model ladder, budgets, error classification, audit
  07-routes/              one file per endpoint
  08-app/                 assembly, banner, listen

src/App.tsx               346 lines: composition only

src/client/               THE FRONT END - see src/client/README.md
  01-config/              what the server says this caller may do
  02-session/             who is signed in
  03-files/               uploads, and the filter that blocks secrets
  04-audit/               editor state, running audits, cost preview
  05-history/             past reports, grouped into sessions
  06-tools/               URL scan and CLI runner
  07-screens/             full-page states
  08-components/          the panels

src/server/__tests__/     Tests for the security, cost and startup logic
src/client/__tests__/     Tests for the upload filter

src/constants.ts          Audit system prompt and response schema
src/lib/estimate.ts       Token and cost maths - shared by server AND UI
src/types.ts              Shared type definitions
src/services/             Front-end API client
src/components/           AuthGate (login/signup)
src/utils/                Report export
```

Each README maps **"I want to change X"** to the file that owns X. Every module
opens with what it does, why it exists, and when you would edit it - and where a
file exists because of a specific bug, the header describes that bug.

## Scripts

| Command | Does |
| --- | --- |
| `npm run dev` | Dev server with hot reload |
| `npm run build` | Production bundle into `dist/` |
| `npm start` | Serves the built bundle |
| `npm run lint` | Type-check (`tsc --noEmit`) |
| `npm test` | Run the test suite (150 tests) |
| `npm run test:watch` | Tests, re-running on change |
| `npm run test:coverage` | Tests with a coverage report |
| `npm run check` | Type-check, test, and build - run before pushing |
| `npm run doctor` | Preflight: verify `.env` and reach the AI provider |
