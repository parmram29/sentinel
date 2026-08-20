# Sentinel

AI-assisted security auditing for source code, configuration files, and live URLs. Paste a payload, upload a folder, or point it at a URL, and Sentinel returns a structured findings report — severity, affected code, remediation steps, and an exportable management summary.

Built with React + Vite on the front end and an Express server that talks to the Claude API, with Supabase handling authentication.

## Features

- **Payload audit** — paste source, IaC, configs, or logs; or upload whole folders (junk files filtered automatically)
- **URL scan** — fetches a page's HTML and inline/external JavaScript for analysis, with SSRF protections
- **CLI runner** *(opt-in)* — runs allowlisted security scanners such as `npm audit`, `semgrep`, and `trivy`
- **Audit history** — recent reports kept in the browser, exportable
- **Built-in defenses** — IP reputation and auto-blocking, honeypot paths, rate limiting, a circuit breaker for API degradation, and a structured SIEM event feed

## Requirements

- Node.js 20 or newer
- A [Supabase](https://supabase.com) project (free tier is fine)
- An [Anthropic API key](https://console.anthropic.com)

## Setup

```bash
git clone https://github.com/parmram29/sentinel.git
cd sentinel
npm install
cp .env.example .env
```

Fill in `.env` — every variable is documented in `.env.example`. The five required ones:

| Variable | Where to find it |
| --- | --- |
| `SUPABASE_URL` | Supabase → Project Settings → API → Project URL |
| `VITE_SUPABASE_URL` | The same Project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | Same page → Secret key (server only) |
| `VITE_SUPABASE_ANON_KEY` | Same page → Publishable key |
| `ANTHROPIC_API_KEY` | console.anthropic.com → API Keys |

Then set `ALLOWED_OPERATORS` to your email. Supabase signup is open by default, so a valid login alone does not grant privileged access — an account must also be on this allowlist.

The server refuses to start if a required variable is missing, and tells you which.

## Choosing the AI backend

Sentinel can run audits through **Claude** (Anthropic) or **Qwen** (Alibaba Model Studio), selected with one variable:

```
AI_PROVIDER=anthropic   # needs ANTHROPIC_API_KEY
AI_PROVIDER=qwen        # needs QWEN_API_KEY (+ QWEN_BASE_URL for a Beijing account)
```

Only the chosen provider's key is required. The audit is a single structured-output call, so switching providers changes no application behaviour — the report format, the security middleware, and the demo budget all work the same either way.

**Why Qwen:** it's roughly 5–10× cheaper per audit than Claude and new Model Studio accounts get a one-time free token allowance, so it's the cheaper way to keep a public demo running. Qwen is reached through its OpenAI-compatible endpoint, which supports the forced function call the audit depends on.

**Pick the region deliberately.** `QWEN_BASE_URL` must match the region your API key belongs to, or a valid key still fails to authenticate. Model names follow from it automatically — the US region requires `-us` suffixed models, and that is derived from the URL rather than being another thing to configure.

| Region | `QWEN_BASE_URL` | Notes |
| --- | --- | --- |
| Singapore / International | `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` | Default. The only region with the new-account free token quota |
| US (Virginia) | `https://dashscope-us.aliyuncs.com/compatible-mode/v1` | Keeps inference in the US; uses `-us` models |
| Beijing / China | `https://dashscope.aliyuncs.com/compatible-mode/v1` | |

| | Claude (default) | Qwen |
| --- | --- | --- |
| Public model | `claude-haiku-4-5` | `qwen-flash` |
| Operator model | `claude-opus-4-6` | `qwen-plus` |
| ~Cost per 50k-char audit | ~$0.02 | ~$0.002 |

Override the model choices with `PUBLIC_MODEL` / `AUDIT_MODEL` if you want something other than the per-provider defaults.

## Public demo mode

To let people try Sentinel without creating an account — a portfolio link, or sending it to someone before an interview — set:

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
| `PUBLIC_MODEL` | `claude-haiku-4-5` | Model for public traffic — far cheaper than Opus |

At the defaults a single audit costs roughly $0.01–$0.03, so $1.00 covers somewhere around 30–100 audits per day. Raise the caps for a richer demo, lower them to stretch the budget further. Signed-in operators are unaffected: they get the full 500,000-character limit and `AUDIT_MODEL` (Opus by default).

When the budget runs out, visitors get a clear "try again tomorrow" message rather than an error, and the exhaustion is recorded in the SIEM feed.

## Running

```bash
# Development — hot reload
npm run dev

# Production — serves the prebuilt bundle
npm run build
npm start
```

Both serve on `http://localhost:3000` (override with `PORT`).

Create your account through the app's signup screen, then confirm the same email appears in `ALLOWED_OPERATORS`.

## Deploying

Sentinel is a long-running Express process, so it needs a host that supports one — Railway, Render, Fly.io, or any VPS. It does not fit serverless platforms like Vercel without rework, because the rate limiter, IP blocklist, and SIEM feed all keep state in memory.

For any deployment:

1. Build command: `npm install && npm run build`
2. Start command: `npm start`
3. Set every required variable from `.env.example` in the host's environment settings
4. Set `NODE_ENV=production` — this serves the built bundle and tightens the Content-Security-Policy
5. Set `ALLOWED_ORIGIN` to your public URL so CORS accepts it
6. Set `TRUST_PROXY_HOPS` to the number of proxies in front of the app (most platforms: `1`)

To share a local instance without deploying, a tunnel works well:

```bash
cloudflared tunnel --url http://localhost:3000
```

The tunnel counts as a proxy hop, so set `TRUST_PROXY_HOPS=1` while using one, and back to `0` when serving localhost directly. Add the printed `https://….trycloudflare.com` origin to `ALLOWED_ORIGIN` so CORS accepts it.

## Troubleshooting

If an audit fails, run the preflight check before reading server logs:

```bash
npm run doctor
```

It reports which variables the server actually sees (keys masked), then makes
one real call to the configured provider using the same forced-function-call
shape the audit uses — a provider can accept plain chat and still reject that,
so a simpler test would pass while the app keeps failing. Failures are
translated into the specific thing to change: a rejected key usually means the
key's region and `QWEN_BASE_URL` disagree; an unrecognised model usually means
the US region's `-us` suffix is missing.

The most common cause of "nothing I change takes effect" is editing
`.env.example` instead of `.env`. Only `.env` is read.

## Security notes

- **Access is allowlist-based.** A Supabase session proves someone registered, not that they are permitted. `ALLOWED_OPERATORS` is the actual authorization boundary.
- **Command execution is off by default.** `/api/execute` runs allowlisted scanners on the host and only responds when `ENABLE_CLI_EXECUTION=true`. Commands run without a shell and reject shell metacharacters. Leave it disabled unless you need it.
- **Never prefix a secret with `VITE_`.** Vite inlines every `VITE_*` variable into the public client bundle. Only the Supabase publishable key and other public values belong there.
- **The SIEM feed at `/api/security/events`** is gated by `SIEM_PASSPHRASE` (a server-only variable, sent via the `X-Sentinel-Passphrase` header).
- **URL scanning resolves DNS and validates every redirect hop** against private, loopback, link-local, and cloud-metadata ranges.

## Project layout

```
server.ts              Express API, auth, security middleware, Claude calls
src/App.tsx            Main UI
src/components/        AuthGate (login/signup)
src/services/          Front-end API client
src/constants.ts       Audit system prompt and response schema
src/utils/             Report export
```

## Scripts

| Command | Does |
| --- | --- |
| `npm run dev` | Dev server with hot reload |
| `npm run build` | Production bundle into `dist/` |
| `npm start` | Serves the built bundle |
| `npm run lint` | Type-check (`tsc --noEmit`) |
| `npm run check` | Type-check and build — run before pushing |
| `npm run doctor` | Preflight: verify `.env` and reach the AI provider |
