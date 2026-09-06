# Sentinel operator manual

Everything needed to install, run and demonstrate Sentinel on a Kali laptop,
in the order you will need it.

Written to be read on the machine you are setting up. If something here
disagrees with what the software does, the software is right and this is a
bug - `npm run doctor` reports the live state and this does not.

| | |
|---|---|
| **Part 1** | [Install on Kali](#part-1-install-on-kali) |
| **Part 2** | [First run](#part-2-first-run) |
| **Part 3** | [Daily operation](#part-3-daily-operation) |
| **Part 4** | [Scanning](#part-4-scanning) |
| **Part 5** | [Measuring it](#part-5-measuring-it) |
| **Part 6** | [When something breaks](#part-6-when-something-breaks) |
| **Part 7** | [Demonstrating it](#part-7-demonstrating-it) |

Related documents, each going deeper on one thing:

- `docs/TWO-MACHINES.md` - Mac and Kali together, tunnels, tokens, MCP
- `docs/SCANNING.md` - nmap and nikto, and the legal boundary
- `docs/TESTING.md` - the four levels of testing
- `docs/PORTABILITY.md` - moving between machines, changing models
- `docs/MATHS.md` - the statistics, for the report
- `docs/RESUME.md` - what is unfinished, generated from the code

---

## Part 1: install on Kali

### What has to be there first

```bash
sudo apt update
sudo apt install -y git postgresql postgresql-client curl
```

**Node must be 20 or newer.** Kali's packaged Node is often older than this
project needs, and the failure is a syntax error deep inside a dependency
rather than anything that says "wrong Node".

```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
exec $SHELL
nvm install 22
node -v
```

If you plan to scan (Part 4), Kali usually has these already:

```bash
sudo apt install -y nmap nikto
```

### The project

```bash
git clone https://github.com/parmram29/sentinel.git
cd sentinel
npm install
```

### The database

```bash
sudo systemctl enable --now postgresql
sudo -u postgres createuser --pwprompt sentinel
sudo -u postgres createdb --owner=sentinel sentinel_dev
```

**Generate the password with `openssl rand -hex 32`, never `-base64`.**
Base64 emits `/` about half the time, and a `/` in a password silently
truncates the connection string - the host parses wrong and the error says
nothing useful. `doctor` checks for this.

### The settings

```bash
cp .env.example .env
```

Then edit `.env`. The minimum for a working install:

```
DATABASE_URL=postgres://sentinel:THE-PASSWORD@localhost:5432/sentinel_dev
AI_PROVIDER=qwen
QWEN_API_KEY=your-alibaba-key
AUDIT_MODEL=deepseek-v4-pro
MODEL_LADDER=deepseek-v4-flash,deepseek-v4-pro
ALLOWED_OPERATORS=markramcharran2002@gmail.com
SESSION_SECRET=run-openssl-rand-hex-32-and-paste-it
HOST=127.0.0.1
```

`.env` is gitignored and stays on this machine. It will not arrive with the
clone, and that is deliberate.

**`HOST=127.0.0.1` is the right setting on a laptop.** Without it the server
binds every interface, and on university wifi that means everyone on the
network can reach the login page over plain HTTP. See Part 3 for reaching it
from another machine.

### Apply the schema

```bash
npm run migrate
```

Expect `19 migrations applied`.

### Create your account

```bash
npm run analyst -- --create markramcharran2002@gmail.com --duty operator
```

It prompts for the password rather than taking it as an argument - arguments
appear in `ps` output and shell history. **The email must match
`ALLOWED_OPERATORS` exactly**, or you will log in successfully and then be
denied on every page, which looks like anything except an allowlist problem.

---

## Part 2: first run

### Check before you start

```bash
npm run doctor
```

This is the single most useful command in the project. It checks the machine,
the settings, the database, the login path and the provider, and makes two
real API calls to prove the model works. Everything green means the next
command will work.

It costs a fraction of a cent. Run it whenever something is confusing.

### Start it

```bash
npm run dev
```

**Read the banner rather than skipping past it.** It prints what the process
actually decided, which is not always what you think you configured:

```
[Sentinel] Server          -> http://localhost:3000
[Sentinel] Mode            : development
[Sentinel] Bound to        : 127.0.0.1
[Sentinel] AI provider     : qwen
[Sentinel] Model ladder    : deepseek-v4-flash  ->  deepseek-v4-pro >20k
[Sentinel] Auth            : argon2id sessions + 1 allowlisted operator(s)
[Sentinel] Net scanning    : disabled
```

Lines worth checking every time:

- **Auth** - `UNAVAILABLE` means no database and nobody can log in
- **`0 allowlisted operator(s)`** - every login will be denied
- **Model ladder** - the models real audits use, which is not necessarily
  `AUDIT_MODEL`

### Prove it works

```bash
curl "http://127.0.0.1:3000/health?probe=live"
curl "http://127.0.0.1:3000/health"
```

The first is liveness and touches no database, so a database outage does not
get the container restarted in a loop. The second is readiness. If the second
says `degraded` and the first says `ok`, the app is fine and the database is
not.

Then open <http://localhost:3000>, log in, and paste some code with a
deliberate problem in it.

**A correct result looks like this**, and the difference between the two lines
is the whole product:

```
[Critical] secret  certain   CWE-798  AWS access key ID committed to source
[Critical] model   probable  CWE-89   Query built by string concatenation
```

One was matched against a published issuer format. The other is a language
model's opinion. The interface, the ranking and the commit status all treat
them differently.

---

## Part 3: daily operation

### Every command

| Command | What it does | Costs money |
|---|---|---|
| `npm run dev` | start with hot reload | no |
| `npm start` | start in production mode | no |
| `npm run doctor` | check everything, end to end | fractions of a cent |
| `npm run reach` | can another machine reach this one | no |
| `npm run migrate` | apply database schema | no |
| `npm run analyst` | create and manage accounts | no |
| `npm run token` | mint API tokens | no |
| `npm run models` | what the provider will serve you | no |
| `npm run probe` | which request shapes a model accepts | fractions of a cent |
| `npm run kev` | refresh the CISA exploited-vulnerability list | no |
| `npm run refs` | check the citations still resolve | no |
| `npm run evaluate` | score the deterministic detectors | no |
| `npm run evaluate -- --model` | score the language model | about $1.40 |
| `npm run resume` | list unfinished work from the code | no |
| `npm run check` | lint, test and build | no |

### Getting updates from the Mac

```bash
git pull
npm install
npm run migrate
npm run check
```

`npm install` and `npm run migrate` are not optional. A pull can bring new
dependencies and new schema, and both fail confusingly if skipped - the
migration runner is idempotent, so running it when nothing changed is free.

### Reaching it from the Mac

With `HOST=127.0.0.1`, from the Mac:

```bash
ssh -N -L 3000:127.0.0.1:3000 mark@KALI-IP
```

`http://localhost:3000` on the Mac is now the Kali box. Encrypted, no firewall
change, no certificate warnings. `docs/TWO-MACHINES.md` covers tokens, the MCP
server, and why this is preferred over exposing the port.

### Keeping the vulnerability data current

```bash
npm run kev
```

CISA adds entries most weeks. A stale snapshot reports a vulnerability that is
being exploited today as though nobody had ever used it. Commit the file after
refreshing: it is what makes an evaluation reproducible.

### Turning the challenge on

Only worth doing on an instance the public can reach. On your own laptop,
leave it off - and it is off by default.

```
TURNSTILE_SITE_KEY=0x4AAA...
TURNSTILE_SECRET_KEY=0x4AAA...
```

Both come free from `dash.cloudflare.com`, Turnstile, Add site. The site key
is public and appears in the page source of every site using a widget; the
secret is not, and must never be given a `VITE_` prefix - Vite writes every
`VITE_` value into the browser bundle as a string literal.

What it protects: anonymous demo audits, which spend your provider budget,
and login, where guessing is the attack. Operators are never challenged, and
neither are service tokens - a program cannot render a widget, so challenging
one would break every CI integration.

What it does not protect against: anybody willing to spend money. Solving
services cost fractions of a cent. This prices out scripts and stuffing
lists, in front of the rate limits and the budget ceiling rather than instead
of them.

**It fails closed.** If Cloudflare cannot be reached, guarded requests are
refused. If that locks you out of your own instance, delete
`TURNSTILE_SECRET_KEY` and restart. `npm run doctor` reports the state, and
refuses to let a secret sit there without a site key - that combination means
the widget cannot render, so nobody can log in at all.

---

## Part 4: scanning

**Read `docs/SCANNING.md` before switching this on.** The first section is
about the Computer Misuse Act, not about software.

```
SCANNING_ENABLED=true
```

The banner will say so, loudly:

```
[Sentinel] Net scanning    : ENABLED (operators only)
[Sentinel] ! Network scanning is ON. Private ranges only. Scan only what you
own or are authorised to test.
```

### Running one

```bash
curl -s -X POST http://127.0.0.1:3000/api/scan \
  -H 'content-type: application/json' \
  -b cookies.txt \
  -d '{"tool":"nmap","profile":"quick","target":"192.168.1.10"}'
```

| tool | profile | what it does |
|---|---|---|
| nmap | `discover` | is the host up, no ports touched |
| nmap | `quick` | top 100 ports with service versions |
| nmap | `full` | all 65535 TCP ports, slow |
| nikto | `web` | default web server checks |

You cannot pass flags. The server builds the command, because nmap's own flags
write files and execute Lua.

Only your own network is scannable unless `SCAN_ALLOWED_TARGETS` says
otherwise. Ranges are refused - a range is how one typo becomes 254 scans.

### The first scan matters more than the rest

```json
"summary": { "hostUp": true, "openPorts": 3, "parsed": 3 }
```

**If `openPorts` is 0 on a host you know is running services, the parser is
not matching your nmap's output.** The parsers were written against documented
formats, not captured output, because neither tool was installed where they
were written. `RESUME(scan-fixtures)` records this.

Check it once, against a box you know. A parser that has silently stopped
matching looks exactly like a clean host.

---

## Part 5: measuring it

This is the part that makes it a capstone rather than a demo.

### Free, and run it often

```bash
npm run evaluate
```

Scores the deterministic detectors against the 100-case labelled corpus:

```
precision  100.0% (95% CI 90.4% to 100.0%, n=36)
recall      97.3% (95% CI 86.2% to 99.5%, n=37)
```

**Recall is not 100% on purpose.** One case is a credential in a `curl -u`
argument that neither tier can anchor on. It is labelled and left failing,
because a corpus with no known misses usually means the corpus was written to
match the detector.

### Paid, and the numbers your report quotes

```bash
npm run evaluate -- --model
npm run evaluate -- --model --no-rules
```

About $1.40 each. It prints the model and the worst-case cost and asks before
spending.

The second is the one still outstanding. It is the same corpus with the rule
pack off, and comparing the two precision lower bounds is the only way to know
whether the pack earns its tokens. If it does not move them, the honest
conclusion is to cut it.

**The current published figure describes a configuration that no longer
exists.** It was measured in JSON mode, before the forced schema was restored;
the next run measures schema enforced with reasoning off, which is a different
model. Expect the numbers to move and do not assume which way.

### What the numbers mean

Quote the **lower bound**, not the point estimate. "At least 90% precision"
is defensible from 36 observations; "100%" is not. `docs/MATHS.md` has the
argument in full, including why the textbook formula collapses to zero width
on a perfect score.

---

## Part 6: when something breaks

**Run `npm run doctor` first.** It exists to answer this, and it checks things
that are invisible from the outside.

| Symptom | Cause |
|---|---|
| A command prints nothing and returns to the prompt | argon2 built for a different Node - see below |
| Login returns 403 with "challenge could not be verified" | Cloudflare unreachable, and the challenge fails closed - remove `TURNSTILE_SECRET_KEY` |
| Everything returns 503 naming `TURNSTILE_SITE_KEY` | the secret is set and the site key is not, so no widget can render |
| `Authentication requires a database` | `DATABASE_URL` not set |
| Login says the password is wrong, and it is not | no account exists - `npm run analyst -- --list` |
| Login works, then every page denies you | your email is not in `ALLOWED_OPERATORS` |
| `Port 3000 is already in use` | an older Sentinel is still running with its old settings |
| `npm error Missing script` | you have not pulled - `git pull` |
| Audits fail with a 401 | the provider key, or the wrong region endpoint |
| Audits fail with a 403 | provider quota or billing |
| `retrying in JSON mode` on every audit | the model refuses forced tool calls - `npm run probe` |
| `/api/scan` returns 503 | nmap or nikto not installed |
| `/api/scan` returns 403 with a token | correct - scanning is operator-only, never bearer |
| Changing a budget in `.env` does nothing | the ceiling is written into the open window when it is created |

### A command that exits silently

```bash
npm run analyst -- --create you@example.com --duty operator
# password prompt, then nothing at all, and no account
echo $?   # 139
```

Exit 139 is a segfault. `argon2` is a native addon: `npm install` builds it
against whichever Node was running at that moment, and switching Node major
versions afterwards - one `nvm use` - leaves a binary the new runtime cannot
load. It does not raise an error you can catch; it takes the process down.

```bash
nvm use 22
node -v
rm -rf node_modules
npm install
```

`npm run doctor` now checks this in a child process and names it, so the
silence only happens once.

### The stale process trap

```bash
lsof -ti tcp:3000 | xargs kill -9
```

A Sentinel left running from an earlier session keeps the port **and** the
settings it read at its own boot. Edit `.env`, restart, and nothing changes:
the new process dies on `EADDRINUSE`, the browser still talks to the old one,
and every request fails for a reason that was fixed an hour ago.

This cost more debugging time than any other single problem in the project.

### Budget ceilings

`/api/budget` can report `monthlyCeilingUsd: 10` from the environment beside a
window whose ceiling is something else, and **the window is what is enforced**.
The ceiling is written into `spend_window` when the period's first request
creates it, so that an operator who raised it by hand is not silently reset.

```sql
UPDATE spend_window SET ceiling_usd = 10
 WHERE scope = 'service_monthly' AND period_label = to_char(now(), 'YYYY-MM');
```

---

## Part 7: demonstrating it

### Before anyone is watching

```bash
git pull && npm install && npm run migrate
npm run check
npm run doctor
npm run kev
```

`npm run check` runs lint, 526 tests and a build. If that is green and
`doctor` is green, everything works.

Run one real audit and one real scan the day before. The failure you have not
seen yet is the one that will happen live.

### What to show, in order

**1. The distinction the whole product is built on.** Audit a file with a
committed AWS key and a concatenated SQL query. Two CRITICALs, one `certain`
from a published issuer prefix, one `probable` from a language model. Show
that the ranking treats them differently and that only one can fail a commit
status.

**2. That the accuracy is measured, not claimed.** `npm run evaluate`, live.
It takes seconds and costs nothing. Point at the confidence interval and say
why you quote the lower bound.

**3. Where the remediation comes from.** Expand a finding: the CWE is a
classification, and the OWASP or NIST citation underneath it is the source of
the fix. Say that a finding outside the rule corpus shows no source at all,
deliberately, because it rests on the model alone.

**4. A scan, if you enabled it.** `nmap quick` against a VM on your own
network. Show that the caller cannot pass flags, and that the results are
ranked alongside code findings rather than in a separate list.

### Questions you should have an answer ready for

**"How do you know it works?"** A 100-case labelled corpus, Wilson intervals,
and a lower bound quoted rather than the point estimate. Growing the corpus
from 25 to 100 cases surfaced three real detector defects that had survived
review.

**"Why not just use the model's confidence?"** Because it is not calibrated
and nothing checks it. Every probability in the ranking is the Wilson lower
bound of what that detector actually did on the corpus.

**"Is the AI making things up?"** Sometimes, and that is measured too. The
model's precision is about 0.5, which is why a model finding can never fail a
build, only a mechanically verified one can.

**"What would you do with more time?"** `npm run resume`. Every unfinished
thing is marked in the code and the index is generated from it, so the answer
is a real list rather than an improvised one.

---

## The three things most likely to catch you

1. **The email in `ALLOWED_OPERATORS` must match the account exactly.**
   Otherwise you log in and are then denied everywhere, which looks like
   anything but an allowlist problem.

2. **A stale server keeps its old settings.** Kill it properly before
   concluding a change did not work.

3. **`.env` does not travel with the clone.** It is gitignored, on purpose.
   Every new machine needs it written again, and `npm run doctor` will tell
   you what is missing.
