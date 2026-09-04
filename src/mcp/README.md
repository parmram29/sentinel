# sentinel-mcp-server

Sentinel's audit engine, exposed as MCP tools so an assistant can audit code
and read findings directly.

## What it exposes

| Tool | Scope | Read-only |
| --- | --- | --- |
| `sentinel_audit_code` | `audit:run` | no - records an inspection, spends budget |
| `sentinel_scan_url` | `scan:url` | yes |
| `sentinel_budget_status` | `audit:read` | yes |

## What it deliberately does not expose

**Nothing here can reach `/api/execute`.**

Command execution has been operator-only, behind a real human login, for the
life of this project. A bearer token held by an automated agent is exactly the
credential that would quietly erode that, and "the model decided to run a
shell command" is the failure this boundary exists to prevent.

Three independent locks, because this is the one that must not fail:

1. No tool is registered for it.
2. `SCOPES` in `src/server/05-auth/token.ts` has no scope that permits it.
3. `ck_service_token_scopes` in `db/migrations/140_service_token.sql` **refuses
   to store** a token carrying one. Verified in `token.integration.test.ts` by
   attempting the insert directly, bypassing the application entirely.

Widening that boundary takes a reviewed, checksummed migration. That is the
correct amount of friction for the line between "read my findings" and "run
commands on my server".

## Setup

**1. Mint a token.** Requires shell access on the host, on purpose - an
endpoint that issues credentials has to be protected by something, and
whatever that something is becomes the real key. Requiring the machine means
there is nothing left to escalate to.

```bash
npm run token -- --mint --label "claude desktop" --scopes audit:run,audit:read
```

Printed once. Only the digest is stored, so there is no recovery path. Lose it
and mint another.

**2. Point a client at it.** For Claude Desktop, in
`claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "npx",
      "args": ["tsx", "/absolute/path/to/sentinel/src/mcp/index.ts"],
      "env": {
        "SENTINEL_API_URL": "http://127.0.0.1:3000",
        "SENTINEL_TOKEN": "snt_..."
      }
    }
  }
}
```

For Claude Code: `claude mcp add sentinel --env SENTINEL_TOKEN=snt_... -- npx
tsx /absolute/path/to/sentinel/src/mcp/index.ts`

**3. Have Sentinel running.** `npm run dev`. The MCP server is a client of the
HTTP API, not a second copy of the engine.

## Why it calls the HTTP API instead of importing the code

Importing `runAudit()` directly would be shorter. It would also bypass rate
limiting, budget admission, IP reputation, scope enforcement and the security
log - which are not incidental to the endpoint, they *are* the endpoint.

A second door into the same room, without the locks, is how a security
boundary quietly stops existing. Speaking HTTP also means this process can run
on a different machine, which is what the remote transport needs.

## Transport

**stdio today.** The server runs as a subprocess of the client on the
operator's own machine. Nothing listens on a port, so there is no new attack
surface and no TLS to get wrong.

That does not skip authentication: this process still calls the API with a
scoped bearer token, so every request is authenticated, scoped, rate limited
and budgeted like any other client's.

**Streamable HTTP when the VPS exists.** The tools do not change; only
`main()` does. Deliberately not SSE, which is deprecated in favour of
streamable HTTP.

## Testing it by hand

```bash
npx @modelcontextprotocol/inspector npx tsx src/mcp/index.ts
```

Set `SENTINEL_TOKEN` and `SENTINEL_API_URL` in the inspector's environment
panel.

## Logging

stderr only, never stdout. On stdio, stdout **is** the protocol channel - one
stray `console.log` corrupts the JSON-RPC stream and the client reports a
parse error that points nowhere near the cause.
