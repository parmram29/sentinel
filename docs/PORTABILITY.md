# Running it anywhere, and moving it

Three questions this answers:

1. How do I run it on Kali on my own machine?
2. How do I move the whole thing to a different laptop without losing anything?
3. How do I change which AI model it uses?

---

## What actually has to be true

Sentinel needs exactly three things. Nothing else about the machine matters:

| | Why |
|---|---|
| **Node 20 or later** | the server runs on it |
| **PostgreSQL 16** | everything that survives a restart lives there |
| **A model to talk to** | an API key, or something local |

Everything else is a convenience. There is no dependency on Docker, on a
particular Linux, on a cloud, or on a hosted database. That is deliberate,
and it is what makes the rest of this document short.

---

## Kali Linux

Kali is Debian underneath, so this is the ordinary Debian path.

### The one-time setup

```bash
sudo apt update
sudo apt install -y nodejs npm postgresql postgresql-contrib git
node --version        # must be v20 or later
```

**If `node --version` says v18 or lower**, Kali's packaged Node is too old.
Use nvm rather than fighting apt:

```bash
curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
exec $SHELL
nvm install 22
```

Kali does not start services automatically, which trips people up:

```bash
sudo systemctl enable --now postgresql
sudo systemctl status postgresql     # should say active (running)
```

Create the database and a role that owns it:

```bash
sudo -u postgres createuser --pwprompt sentinel
sudo -u postgres createdb --owner=sentinel sentinel_dev
```

### The project

```bash
git clone https://github.com/parmram29/sentinel.git ~/sentinel
cd ~/sentinel
npm ci

cp .env.example .env
nano .env
```

Set at minimum:

```
DATABASE_URL=postgres://sentinel:the-password-you-chose@localhost:5432/sentinel_dev
AI_PROVIDER=qwen
QWEN_API_KEY=your-key
ALLOWED_OPERATORS=markramcharran2002@gmail.com
```

Then:

```bash
npm run migrate                              # applies all 19 migrations
npm run analyst -- --create you@example.com --duty operator
npm run dev
```

Open <http://localhost:3000>.

### Kali-specific things worth knowing

- **`npm ci` failing on argon2.** It ships prebuilt binaries for x86-64 and
  arm64 and needs no compiler. If it tries to build from source you are on an
  unusual architecture: `sudo apt install -y python3 make g++` and retry.
- **Port 3000 in use.** Kali runs a lot of things. `sudo ss -lptn 'sport = :3000'`
  names the culprit, or set `PORT=3100` in `.env`.
- **Running as root.** Kali encourages it and the app does not care, but
  PostgreSQL's `peer` authentication will then try to log you in as `root`
  rather than `sentinel`. The `DATABASE_URL` above uses a password over TCP,
  which sidesteps it entirely.
- **You do not need Docker on Kali.** The Compose stack in `compose.yaml` is
  for a server. Locally, `npm run dev` with a system PostgreSQL is simpler and
  gives you hot reload.

### If you would rather use Docker on Kali

```bash
sudo apt install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"   # then log out and back in

cp deploy/env.example .env && nano .env
docker compose -f compose.yaml -f deploy/compose.local.yaml \
    up -d --build db migrate app
```

---

## Moving to another laptop

The repository is not the system. The **database** is. Losing the repository
costs you a `git clone`; losing the database costs you every audit, every
finding, every triage decision and the whole spend ledger.

### On the old machine

```bash
cd ~/sentinel

# 1. Everything that cannot be reconstructed.
pg_dump "$DATABASE_URL" | gzip > ~/sentinel-data.sql.gz

# 2. The settings, which are gitignored and therefore NOT in the clone.
cp .env ~/sentinel-env-backup
```

Copy both to the new machine over a USB stick, `scp`, or Tailscale. **Not
over email or a chat app** - `.env` contains your API key and your database
password in plain text.

### On the new machine

```bash
# Same three prerequisites as above, then:
git clone https://github.com/parmram29/sentinel.git ~/sentinel
cd ~/sentinel && npm ci

cp ~/sentinel-env-backup .env
nano .env        # fix DATABASE_URL if the username or password differ here

sudo -u postgres createuser --pwprompt sentinel
sudo -u postgres createdb --owner=sentinel sentinel_dev

# Restore BEFORE migrating.
gunzip -c ~/sentinel-data.sql.gz | psql "$DATABASE_URL"

# Applies only what the dump did not already contain. The schema_revision
# table travels inside the dump, so the runner knows exactly where it is.
npm run migrate

npm run dev
```

Then delete the copies:

```bash
shred -u ~/sentinel-env-backup ~/sentinel-data.sql.gz
```

### Why this works cleanly

- **Migrations are checksummed and forward-only.** The `schema_revision` table
  records what has been applied, and it is inside the dump. So `npm run
  migrate` on the new machine applies exactly the migrations written since the
  dump, and nothing twice.
- **Nothing is stored outside PostgreSQL.** No local files, no browser
  storage, no cloud service holding state. Phase 1 existed to make that true.
- **Fingerprints are path-normalised.** `/home/mark/sentinel/src/api.ts` and
  `/home/newuser/sentinel/src/api.ts` produce the same identity, so your
  findings do not all reappear as new after the move. That was a real bug,
  caught by a test, and this is the case it was fixed for.

### Architecture changes are fine

Intel to Apple Silicon, x86 to ARM: `npm ci` reinstalls native modules for the
new architecture. **Do not copy `node_modules` across** - a macOS-built
`argon2` will not load on Linux, and the failure appears later as a login that
throws rather than an install that fails.

---

## Changing the AI model

`src/server/01-config/models.ts` opens with a section headed
**HOW TO CHANGE WHICH MODEL RUNS**. The short version:

### Swapping model or provider needs no code

Edit `.env`, restart:

```
AI_PROVIDER=anthropic
AUDIT_MODEL=claude-sonnet-4-6      what a logged-in operator gets
PUBLIC_MODEL=claude-haiku-4-5      what an anonymous visitor gets
```

Leave any blank for the built-in default.

### Adding a model the code has never heard of

Two steps, and the second is the one to remember:

1. Put its name in `AUDIT_MODEL` or `PUBLIC_MODEL`.
2. **Add it to `PRICING` in `models.ts`.** Skip this and it still runs, but it
   is priced at `FALLBACK_RATE`, which is deliberately the most expensive rate
   in the table. Your budget then drains several times faster than the real
   cost and audits start being refused for a ceiling you have not reached.

That is the safe direction to be wrong in, but it is still wrong.

### Running a model locally, on this laptop

Anything speaking the OpenAI wire format works through the existing path,
because that path *is* an OpenAI-compatible client. Ollama, LM Studio, vLLM,
OpenRouter, DeepSeek, Together:

```
AI_PROVIDER=qwen
QWEN_BASE_URL=http://localhost:11434/v1     Ollama on this machine
QWEN_API_KEY=ollama                          any non-empty string
AUDIT_MODEL=qwen2.5-coder:14b                whatever `ollama list` shows
```

Then add that model to `PRICING` with `input: 0, output: 0`. Local inference
costs no money, and a budget that charges for it will refuse audits for no
reason.

Two notes if you go local on Kali:

- **`providerFor` dispatches on the model NAME, not on `AI_PROVIDER`.**
  Anything starting with `qwen` goes to the OpenAI-compatible client. If your
  local model is not called `qwen`-something, either name it that way in
  Ollama or extend `providerFor` in `01-config/env.ts`.
- **A 14B model wants roughly 10 GB of RAM.** On 8 GB use a 7B and expect the
  audit to take longer than a hosted call, not shorter.

### A provider that is not OpenAI-compatible

Gemini and Bedrock need a new client in `06-ai/providers.ts` and a dispatch
arm in `06-ai/audit.ts`. That is a real change, not a setting, and the two
existing clients are the template.

---

## What breaks if you skip a step

| Symptom | Cause |
|---|---|
| `DATABASE_URL is not set` | `.env` missing or blank. It is gitignored, so a fresh clone has none. |
| `connect ECONNREFUSED ...:5432` | PostgreSQL is not running. `sudo systemctl start postgresql` |
| Login always fails | The address is not in `ALLOWED_OPERATORS`. It is read from the environment, not the database, so an account alone is not enough. |
| Audits refused, budget looks empty | A model missing from `PRICING`, being charged at `FALLBACK_RATE`. |
| Every old finding reappears as new | Fingerprints changed. Expected only if you edited `fingerprint.ts`; otherwise the path normaliser should have prevented it. |
| `model not found` from the provider | Region suffix. See `withRegion` in `models.ts`: the US endpoint needs `-us` names. |

## Switching to DeepSeek (or anything else on Alibaba Model Studio)

### First: is it actually available on your account?

```bash
npm run models -- --grep deepseek
```

This asks the provider what your key may call. It costs nothing - listing
models is not an inference call - and it beats reading a console, because it
answers for the account and key the app will actually use.

```
  ! deepseek-v3    $    5 in  $   25 out   NOT PRICED - charged at the fallback rate
  ! deepseek-r1    $    5 in  $   25 out   NOT PRICED - charged at the fallback rate
```

If nothing comes back, the model is not activated yet. In Model Studio that
is done from the model catalogue in the console: find the DeepSeek models and
activate or subscribe to them for your workspace, in the same region your
`QWEN_BASE_URL` points at. Region matters - a model activated in Singapore is
not available on the US endpoint. Re-run the command until the name appears;
that is the only confirmation worth having.

The `!` and the fallback rate are the second half of the answer, and the half
that costs money. See below.

### Then: the switch itself

Model Studio serves DeepSeek from the same endpoint, with the same key, as
Qwen. So the switch is one line:

```
AUDIT_MODEL=deepseek-v3
```

`QWEN_API_KEY` and `QWEN_BASE_URL` stay exactly as they are, despite the
names. They configure the OpenAI-compatible client, and Qwen is simply the
first thing that path was pointed at.

### Two things that used to bite

**Dispatch is by model name.** `providerFor()` decides which client serves a
call from the name, not from `AI_PROVIDER`, because the model ladder can
escalate across vendors inside one session and a single global setting cannot
answer "who serves THIS call". It used to match only `qwen`, so `deepseek-v3`
fell through to Anthropic and failed with `No ANTHROPIC_API_KEY configured` -
an error naming the wrong provider, the wrong variable, and a key you have no
reason to own. `OPENAI_COMPATIBLE_PREFIXES` in `01-config/env.ts` now lists
both. Add to it when pointing at a vendor whose names start with something
else.

**The `-us` suffix is a Qwen naming convention, not a region flag.** On the
US (Virginia) endpoint, Alibaba's own models are `qwen-plus-us`. DeepSeek is
not spelled that way, so the suffix is applied by NAME rather than by
provider - otherwise a working `deepseek-v3` would become a `deepseek-v3-us`
that resolves nowhere, and only in one region.

### Then add the price

```ts
// src/server/01-config/models.ts, section 1.3.3
"deepseek-v3": { input: ?, output: ? },   // USD per million tokens
```

**Take the numbers from Model Studio's own pricing page.** They are not
guessed here on purpose: a wrong rate in this table is a wrong budget, and
the whole point of the ledger is that the ceiling means something.

Until it is in the table the model is charged at `FALLBACK_RATE`, the most
expensive rate there is. That is the safe direction - an unpriced model must
never UNDER-charge - but your $10 budget will be consumed several times
faster than the real spend, and audits will start being refused for a ceiling
you never actually reached. The startup banner now warns when the configured
model is not in the table, so this is visible rather than mysterious:

```
[Sentinel] ! AUDIT_MODEL="deepseek-v3" is not in the pricing table, so it is
             charged at the fallback rate of $5/$25 per million tokens.
```

### And re-measure

`DETECTOR_EVIDENCE` in `src/lib/risk.ts` holds 53/121, measured on
**qwen-plus specifically**. A different model has a different precision, so
that number now describes something you are no longer running:

```bash
npm run evaluate -- --model
```

The `RESUME(model-evidence)` marker says the same thing at the line you would
edit. `npm run resume` lists it.
