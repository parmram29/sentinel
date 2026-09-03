# Testing Sentinel

Four levels, cheapest first. Each one answers a different question, and the
first three cost nothing.

| | Answers | Cost |
|---|---|---|
| 1. Test suite | is the logic right | free |
| 2. Evaluation | how good is the detection | free without `--model` |
| 3. The running app | does it work end to end | free with a mock provider |
| 4. Paid evaluation | how good is the *model* | about $1.92 |

Every command below was run against a real PostgreSQL 16 before being
written down.

---

## 1. The test suite

```bash
npm run lint     # tsc --noEmit
npm run test     # 575 tests
npm run build    # vite build
```

`npm run check` runs all three.

**Integration tests skip themselves when `DATABASE_URL` is unset**, which is
how CI stays green with no credentials. That is convenient and it means a
green run on a laptop with no database has NOT tested persistence, the
budget ledger, search or the queue. To run those:

```bash
DATABASE_URL=postgres://localhost:5432/sentinel_dev npm run test
```

Look for `Test Files 31 passed`. Fewer files means some skipped.

---

## 2. The evaluation, without spending anything

```bash
npm run evaluate
```

Scores the deterministic detectors against the 100-case labelled corpus in
`eval/`. Expect:

```
precision  100.0% (95% CI 90.4% to 100.0%, n=36)
recall      97.3% (95% CI 86.2% to 99.5%, n=37)
clean files left alone   43 of 43
```

**Recall is not 100% on purpose.** `eval/corpus/backup-cron.sh` is a
credential in a `curl -u` argument that neither detection tier can anchor
on. It is labelled and left failing, because a corpus with no known misses
usually means the corpus was written to match the detector.

Add `--verbose` to list every miss and every false positive by line.

---

## 3. The running application

This is the one worth doing before showing anybody the project, and it needs
no API key: point the provider at a local mock and the whole pipeline runs.

### Start a database

```bash
createdb sentinel_dev
DATABASE_URL=postgres://localhost:5432/sentinel_dev npm run migrate
```

Expect `19 migrations applied`.

### Configure

`.env` in the repository root:

```
DATABASE_URL=postgres://localhost:5432/sentinel_dev
AI_PROVIDER=qwen
QWEN_API_KEY=anything-nonempty-for-a-mock
QWEN_BASE_URL=http://127.0.0.1:4599/v1
ALLOWED_OPERATORS=you@example.com
SESSION_SECRET=any-long-random-string
PORT=3000
```

### Start it

```bash
npm run dev
```

**The startup banner is itself a test.** Read it rather than skipping past:

```
[Sentinel] Auth            : argon2id sessions + 1 allowlisted operator(s)
[Sentinel] Public demo     : ON - qwen-flash, $0.50/day, 50,000 char cap
[Sentinel] CLI execution   : disabled
[Sentinel] Honeypot paths  : 41 traps armed
```

`0 allowlisted operator(s)` means every login will be denied. The site will
come up looking perfectly healthy and nobody will be able to sign in.

### Check it is alive

```bash
curl "http://127.0.0.1:3000/health?probe=live"   # {"status":"ok"}
curl "http://127.0.0.1:3000/health"              # {"status":"ok","database":"up"}
```

The first is liveness and touches no database, so a database outage does not
make the container get restarted in a loop. The second is readiness. If the
second says `degraded` and the first says `ok`, the app is fine and the
database is not.

### Audit something

Open <http://localhost:3000> and paste code in, or use the API:

```bash
curl -s -X POST http://127.0.0.1:3000/api/audit \
  -H 'content-type: application/json' \
  -d '{"inputCode":"const K = \"AKIAIOSFODNN7EXAMPLE\";","filePath":"demo.js"}'
```

The field is `inputCode`, not `code`.

**What a correct result looks like.** Given a file with a committed AWS key
*and* a concatenated SQL query, both detectors fire and the two findings are
marked differently:

```
[Critical] secret  certain   CWE-798  AWS access key ID committed to source
[Critical] model   probable  CWE-89   Query built by string concatenation
```

That difference is the whole product. One was matched against a published
issuer format; the other is a language model's opinion, and the interface,
the ranking and the commit status all treat them differently.

`isSecure` must be `false` whenever a credential was found, whatever the
model concluded about the rest of the file.

### Check it was stored and is searchable

```bash
curl "http://127.0.0.1:3000/api/history"
curl "http://127.0.0.1:3000/api/weaknesses/search?q=injection"
```

History carries a real `costUsd` per audit. Search is PostgreSQL full-text
with ranking, not a `LIKE` scan.

---

## 4. The paid evaluation

Only this one measures the language model, and only this one costs money.

```bash
npm run evaluate -- --model
npm run evaluate -- --model --no-rules
```

It prints the model and the worst-case cost and asks before spending. Check
that line says the model you expect before answering `y`: a mistyped
`AUDIT_MODEL` pointing at a frontier model turns a $1.92 run into a $10 one,
which is the entire monthly budget.

**It runs four audits at once.** Billing is per token, not per second, so
concurrency costs the same and finishes several times sooner. Measured
against a mock with a 300ms response:

```
concurrency 1    31.6s
concurrency 4     8.7s     (the default)
concurrency 8     5.3s
```

Raise it with `--concurrency 8` if your account's rate limit allows, or drop
to `--concurrency 1` for the old sequential behaviour. The ceiling is rate
limits, not cost: a 429 storm turns a slow run into a failed one. Output
order and the final score are identical at every setting - results are held
by index and flushed in corpus order - so two runs stay comparable.

**It gives up on a provider that keeps saying no.** After three consecutive
`auth`, `quota` or `model` failures it stops:

```
ABORTED: 3 consecutive auth failures - asking again cannot fix this.
Fix the provider account, then run this again.
```

This exists because a run exhausted its free quota halfway through and then
made 51 more doomed calls before reporting a score that was unusable anyway.
Skipping one bad file is right; hammering a provider that has refused fifty
times is not. The streak resets on any success, so a merely flaky provider
never trips it.

Anything not attempted is recorded as failed, so the denominator can never
quietly include files nobody measured.

The second run is the one that matters. It is the same corpus with the rule
pack off, and comparing the two precision lower bounds is the only way to
know whether the pack earns its tokens. If it does not move them, the honest
conclusion is to cut it.

Most recent measurement, deepseek-v4-pro with the pack on:

```
precision  51.5%   95% CI [41.7%, 61.2%]   n=97
recall     94.3%   95% CI [84.6%, 98.1%]   n=53
```

The model finds nearly everything and is wrong about as often as it is right
when it speaks. That is why a model finding never fails a commit status.

**Do not read this as an improvement over qwen-plus.** That run scored 43.8%
with a 95% CI of [35.3%, 52.7%], which overlaps the above across a wide band.
The two samples cannot distinguish the models. Higher, yes; better, not
demonstrated.

**That run lost 5 files in 100, and it should not happen again.** DeepSeek
refused a forced tool call, so the audit fell back to JSON mode, which is a
weaker guarantee than a provider-enforced schema, and 5 files returned output
that would not parse. They are listed under an `INCOMPLETE` banner and
excluded from the denominator, which is why `n` is 97.

The cause was `tool_choice` conflicting with DeepSeek's reasoning mode, not a
model without tools. The audit now sends `enable_thinking: false` on the tool
path for those models and gets the schema back. **The numbers above predate
that fix**, so the next `--model` run measures a different thing: schema
enforced, and reasoning off, which is a different model. Expect the failures
to disappear and the precision to move in some direction.

If a model ever does start failing this way, ask the provider rather than
guessing:

```bash
npm run probe
```

Four small requests, a fraction of a cent, and it names the request shape the
model will accept.

---

## Things that will confuse you once

**Changing a budget in `.env` does not change an open window.** The ceiling
is written into `spend_window` when the period's first request creates it,
and `ensureWindow` uses `ON CONFLICT DO NOTHING` so that an operator who
raised a ceiling by hand is not silently reset by the next request. So
`/api/budget` can report `monthlyCeilingUsd: 10` from the environment beside
a window whose `ceilingUsd` is something else, and **the window is what is
enforced**. To change it, update the row:

```sql
UPDATE spend_window SET ceiling_usd = 10
 WHERE scope = 'service_monthly' AND period_label = to_char(now(), 'YYYY-MM');
```

**An empty `ALLOWED_OPERATORS` denies everyone.** Nothing refuses to start.
The banner warns and that is the only sign.

**A `/` in the database password breaks the connection string.** Compose
pastes it into `postgres://user:PASSWORD@db:5432/...` with no encoding.
Generate with `openssl rand -hex 32`, never `-base64`.

**`npm run evaluate` with no `DATABASE_URL`** still works. It calls the
detectors directly and does not persist, so it is a fine smoke test on a
machine with no database.
