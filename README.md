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

Then set `ALLOWED_OPERATORS` to your email. Supabase signup is open by default, so a valid login alone does not grant access — an account must also be on this allowlist. **If you leave it empty, every account is denied.**

The server refuses to start if a required variable is missing, and tells you which.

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
