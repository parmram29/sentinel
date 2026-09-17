# The server, by section

`server.ts` at the repository root is 35 lines: build the app, listen. Everything
else lives here, numbered so that a directory listing is the table of contents
and the number tells you where a file sits in the dependency order.

**Layer N may import from layers 1..N. It must never import from N+1.** That one
rule is what keeps the tree acyclic and what makes "where do I put this?"
answerable without reading the whole codebase.

---

## Find the file by what you want to change

| I want to... | Open |
| --- | --- |
| Change a limit, budget, or cap | `01-config/limits.ts` |
| Add a required setting | `01-config/env.ts` |
| Update model prices, or add a model | `01-config/models.ts` |
| Change what gets logged | `02-observability/siem.ts` |
| Tune the database pool | `02-data/pool.ts` |
| Change how migrations are applied | `02-data/migrate.ts` |
| Tune queue retries or concurrency | `02-data/queue.ts` |
| Change what a queued audit does | `06-ai/worker.ts` |
| Change search ranking | `db/migrations/160_*.sql` (the weights) |
| Change the schema itself | `db/migrations/` - a **new** numbered file |
| Tune blocking / strikes | `03-security/reputation.ts` |
| Allow or block an IP range for URL scans | `03-security/ssrf.ts` |
| Permit another CLI scanner | `03-security/commands.ts` |
| Add a honeypot path | `03-security/honeypot.ts` |
| Change what a log line becomes | `03-ingest/parsers/` - one file per source |
| Add a source parser (sshd, nginx, ...) | `03-ingest/parsers/` **and** a row in `parsers/index.ts` |
| Change how the syslog receiver binds | `03-ingest/syslog-server.ts` |
| Add or tune a detection rule | `03-ingest/detect.ts` (the `RULES` array) |
| Change what an event must have to store | `03-ingest/event.ts` (the validator) |
| Change a security header or the CSP | `04-http/headers.ts` |
| Let a new origin call the API | `04-http/cors.ts` |
| Change who is allowed to do what | `05-auth/access.ts` |
| Change password hashing cost | `05-auth/password.ts` |
| Change session lifetime or cookie flags | `05-auth/session.ts` |
| Change what a service token may do | `05-auth/token.ts` **and** a new migration |
| Create or manage an account | `npm run analyst` |
| Change how a model is chosen | `06-ai/ladder.ts` |
| Change how budget is enforced | `06-ai/budget.ts` |
| Make a provider error clearer | `06-ai/errors.ts` |
| Change how the AI is called | `06-ai/audit.ts` |
| Change what an endpoint returns | `07-routes/<name>.ts` |
| Add an endpoint, or reorder middleware | `08-app/create-app.ts` |

---

## The sections

### 1 - config
Settings, resolved once at startup. Imports nothing else in `src/server`.

| File | Owns |
| --- | --- |
| `env.ts` | Loads `.env`, picks the provider, **exits if a required setting is missing** |
| `limits.ts` | Every "how much" number: payload caps, token caps, budgets, rate limits |
| `models.ts` | Region suffixes, default model per role, the price table |

### 2 - observability
| File | Owns |
| --- | --- |
| `siem.ts` | The structured security event log. Imported by nearly everything, which is why it depends on nothing |

### 3 - security
Pure logic. No Express types here - these are functions you could unit-test
without an HTTP server.

| File | Owns |
| --- | --- |
| `reputation.ts` | Strikes and the block list |
| `crowdsec.ts` | Optional external threat feed. Fails **open**, but always logs |
| `ssrf.ts` | URL safety: DNS resolution and per-redirect-hop validation |
| `compare.ts` | Timing-safe string comparison |
| `threats.ts` | Payload signature scan. Logs, **never blocks** |
| `commands.ts` | The CLI allowlist and metacharacter rejection |
| `circuit.ts` | Circuit breaker for provider outages |
| `honeypot.ts` | Paths only an attacker requests |

### 3 - ingest
The SIEM intake: a raw log line becomes a canonical event row. Pure logic,
like security - the receiver is the one file that touches a socket. Shares the
number 3 with `03-security` and `03-detect` because all three are the layer
below HTTP; the directory name says which.

| File | Owns |
| --- | --- |
| `event.ts` | The canonical shape, the per-event validator, and the batch store |
| `parsers/syslog.ts` | The RFC 3164 / 5424 envelope: when, host, tag, severity |
| `parsers/sshd.ts` | auth.log / sshd lines: failed and accepted logins |
| `parsers/weblog.ts` | nginx / apache combined access format |
| `parsers/index.ts` | Routes a line to its parser and merges into one event |
| `syslog-server.ts` | The UDP + TCP listener. Off unless `SYSLOG_ENABLED=true` |
| `detect.ts` | Correlation over stored events: brute force, scanning, root login. ATT&CK-mapped |

### 4 - http
Express-aware middleware.

| File | Owns |
| --- | --- |
| `request.ts` | Request id, `getIP`, `getRid`, and the request-scoped accessors |
| `guards.ts` | `ipGuard`, `uaGuard` - the two cheapest refusals |
| `rate-limit.ts` | Fixed-window rate limiting |
| `headers.ts` | Security headers and the CSP |
| `cors.ts` | Origin policy and exposed headers |

### 5 - auth
| File | Owns |
| --- | --- |
| `supabase.ts` | **Authentication** - who are you |
| `access.ts` | **Authorisation** - what may you do. `ALLOWED_OPERATORS` lives here |

> These are two different questions. Conflating them is what produced a
> remote-code-execution path in this codebase. See the header in `access.ts`.

### 6 - ai
| File | Owns |
| --- | --- |
| `ladder.ts` | Logarithmic model selection |
| `budget.ts` | Daily and monthly spend, and the governor |
| `errors.ts` | Failure classification, and what may be retried |
| `providers.ts` | The two SDK clients |
| `audit.ts` | The call itself, with the JSON fallback |

### 7 - routes
One file per endpoint. Each is a plain handler; its guards are attached in 8.1.

| File | Endpoint |
| --- | --- |
| `audit.ts` | `POST /api/audit` |
| `url-scan.ts` | `POST /api/url-scan` |
| `execute.ts` | `POST /api/execute` |
| `webhook.ts` | `POST /api/webhook` |
| `runtime.ts` | `GET /api/runtime` |
| `events.ts` | `GET /api/security/events` |

### 8 - app
| File | Owns |
| --- | --- |
| `create-app.ts` | **Middleware order** - read it as a design document |
| `banner.ts` | The startup banner |
| `listen.ts` | Listening, and the `EADDRINUSE` explanation |

---

## Conventions

Every file opens with a header block stating **what it does**, **why it exists**,
and **when you would edit it**. Where a file exists because of a specific bug,
the header describes that bug - the reasoning is worth more than the rule.

Section numbers appear in the header (`3.3`) and in cross-references (`see 6.2`),
so you can jump between files without a search.

Renumbering is deliberately awkward. If you add a file, give it the next number
in its section rather than inserting one in the middle.

---

## Two directories share the number 02

`02-observability` and `02-data` sit at the same layer, and that is deliberate
rather than an accident of naming.

The rule is that layer N may import 1..N and never N+1. Two directories can
share a number as long as **neither imports the other**, and these do not:
`02-data/pool.ts` never calls `siem()`. A pool hands out connections and
reports failures; deciding that a failure is a security event is a judgement
made one layer up, by the code that asked for the connection.

Keeping that decision out of the pool is what lets both live at layer 2. It
also means the pool can be tested without a logger, and the logger without a
database.

The alternative was renumbering `03-security` through `08-app` to make room,
which would have touched every file in the tree to express something the
import graph already says.
