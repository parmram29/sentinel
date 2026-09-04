# Deploying Sentinel

This is a runbook. Follow it top to bottom on a fresh server and you get a
working deployment with HTTPS; every step says what it is for, so when
something goes wrong later you know which step to reread.

Everything here has been run. The commands are not sketches.

---

## What you are building

```
        internet
           |
       443 / 80                     the only ports open on the box
           |
      +---------+
      |  caddy  |                   TLS, obtained and renewed automatically
      +---------+
           |  edge network
      +---------+
      |   app   |                   Node, non-root, read-only filesystem
      +---------+
           |  backend network  (internal: no route to the internet)
      +---------+
      |   db    |                   PostgreSQL, no published port at all
      +---------+
```

Four containers, two networks, three volumes. The database is not reachable
from outside the machine, and this is enforced by there being no route rather
than by a firewall rule someone has to maintain.

---

## Try it on your own machine first

Do this before touching a server. It runs the real production image locally,
so anything that is going to go wrong goes wrong on your laptop, where it
costs you five minutes instead of a broken deployment.

**From inside the repository**, not your home folder:

```bash
cd ~/path/to/sentinel        # wherever you cloned it
git pull

cp deploy/env.example .env
nano .env                    # POSTGRES_PASSWORD and your provider key
                             # SENTINEL_DOMAIN and ACME_EMAIL can stay as they are

docker compose -f compose.yaml -f deploy/compose.local.yaml \
    up -d --build db migrate app
```

Then open <http://localhost:3000>, and create an account:

```bash
docker compose -f compose.yaml -f deploy/compose.local.yaml \
    exec app node --import tsx scripts/analyst.ts \
    --create you@example.com --duty operator
```

Stop it with `down`, or `down -v` to also delete the data.

Two details worth understanding rather than copying:

- **Naming `db migrate app` at the end is what leaves Caddy out.** An override
  file can change a service but cannot remove one. Caddy on a laptop would ask
  Let's Encrypt for a certificate for a domain your machine does not own, fail
  the challenge, and retry into a week-long rate limit.
- **The override publishes port 3000**, which the server deliberately does not.
  On a server the app is reachable only through Caddy; here there is no Caddy,
  so without this nothing would be reachable at all.

This is not the development workflow. For writing code keep using `npm run
dev`, which has hot reload and does not rebuild an image on every change. Come
here when the question is specifically whether the *deployment* works, because
this reproduces the things that differ: `NODE_ENV=production`, the built front
end served from `dist` instead of through Vite, devDependencies absent, and a
non-root user on a read-only filesystem.

---

## Before you start

You need:

- A server. 2 vCPU and 4 GB of RAM is comfortable; the model does the heavy
  work elsewhere, so this box mostly waits on the network. A Hetzner CX22 or
  equivalent is plenty.
- A domain name.
- Docker Engine with the Compose plugin.
- An API key for whichever provider you are using.

**Point DNS at the server first.** Caddy proves it controls the domain by
answering a challenge on it, so an A record that does not yet resolve here
means certificate issuance fails on the first start. Do this, then wait for
it to actually resolve:

```bash
dig +short sentinel.example.com     # must print your server's IP
```

---

## 1. Get the code onto the server

```bash
sudo mkdir -p /opt/sentinel && sudo chown "$USER" /opt/sentinel
git clone https://github.com/parmram29/sentinel.git /opt/sentinel
cd /opt/sentinel
```

## 2. Write the settings

```bash
cp deploy/env.example .env
openssl rand -hex 32             # copy this for POSTGRES_PASSWORD
nano .env
```

Fill in at minimum `SENTINEL_DOMAIN`, `ACME_EMAIL`, `POSTGRES_PASSWORD`, the
API key for your provider, and `ALLOWED_OPERATORS`.

**Hex, not base64, for the password.** Compose pastes it straight into
`postgres://user:PASSWORD@db:5432/sentinel` with no encoding, so a `/`, `@`
or `#` breaks the URL and the app cannot reach its own database. Base64
carries a `/` about half the time. Hex cannot.

**`ALLOWED_OPERATORS` is the one that fails quietly.** Compose refuses to
start without `SENTINEL_DOMAIN`, `ACME_EMAIL` or `POSTGRES_PASSWORD`, so you
cannot forget those. Nothing refuses to start on an empty
`ALLOWED_OPERATORS` - the stack comes up, the site serves, and every login is
denied, because an empty allowlist denies everyone by design. The startup
banner warns; read it.

`.env` is gitignored and excluded from the Docker build context. Nothing in
it is ever committed and nothing in it reaches an image layer. Generate the
database password rather than choosing one.

## 3. Start it

```bash
docker compose up -d --build
```

The first run takes a few minutes: it builds the image, starts PostgreSQL,
waits for it to become genuinely healthy, applies all 17 migrations, then
starts the app and Caddy.

Watch it happen:

```bash
docker compose logs -f
```

You are looking for `17 migrations applied` from `migrate`, then the app's
banner, then Caddy obtaining a certificate.

## 4. Check it

```bash
curl https://sentinel.example.com/health
# {"status":"ok","database":"up"}
```

Then open the domain in a browser. You should get the Sentinel interface over
HTTPS with a valid certificate.

## 5. Create your operator account

The stack starts with no accounts. Create yours from inside the running
container, so the password is never in your shell history or in a file:

```bash
docker compose exec app node --import tsx scripts/analyst.ts \
  --create you@example.com --duty operator
```

It prompts twice for the password. Use something long; there are no
composition rules, and a passphrase beats `Password1!`.

The address must also appear in `ALLOWED_OPERATORS` in `.env`. That list is
read from the environment rather than from the database on purpose: an
attacker with write access to the `analyst` table still cannot promote
themselves to operator. Changing it takes a shell on this machine.

---

## Routine operations

### Deploy a new version

```bash
cd /opt/sentinel
git pull
docker compose up -d --build
```

Compose replaces the app container. The old one gets SIGTERM, finishes the
requests it is already serving, releases any budget it was holding, closes
the queue and the pool, and exits, all inside about ten seconds. Migrations
run first and the app does not start if they fail.

There is a gap of a second or two with no app. That is honest for a single
box, and a second replica behind Caddy is the fix when it stops being
acceptable.

### Read the logs

```bash
docker compose logs -f app          # the application
docker compose logs -f caddy        # TLS and proxying
docker compose ps                   # what is running and healthy
```

Security events also go to the database and outlive the container:

```bash
docker compose exec db psql -U sentinel -d sentinel -c \
  "SELECT occurred_at, gravity, signal, origin_address
     FROM guard_event ORDER BY guard_event_id DESC LIMIT 20;"
```

### Check the spend

```bash
docker compose exec db psql -U sentinel -d sentinel -c \
  "SELECT period_label, ceiling_usd, held_usd, charged_usd FROM spend_window;"
```

`held_usd` should sit at or near zero when nothing is running. A hold that
stays up with no traffic means an audit died between its hold and its charge,
which is the exact thing the graceful shutdown exists to prevent.

### Back up

```bash
./deploy/backup.sh                  # nightly
./deploy/backup.sh --verify         # weekly: proves the dump restores
```

Schedule both with `crontab -e`:

```
15 3 * * *  cd /opt/sentinel && ./deploy/backup.sh >> /var/log/sentinel-backup.log 2>&1
15 4 * * 0  cd /opt/sentinel && ./deploy/backup.sh --verify >> /var/log/sentinel-backup.log 2>&1
```

Take the dumps off this machine as well. A backup stored only on the server it
protects covers a bad `DELETE` and covers nothing else.

### Restore

```bash
docker compose stop app
gunzip -c /var/backups/sentinel/sentinel-TIMESTAMP.sql.gz \
  | docker compose exec -T db psql -U sentinel -d sentinel
docker compose start app
```

Stop the app first. Restoring underneath a running application means it holds
connections to tables being dropped and recreated.

### Roll back

```bash
git checkout <previous-commit>
docker compose up -d --build
```

Note the asymmetry: **code rolls back, schema does not.** Migrations are
forward-only. Rolling the code back to before a migration means running old
code against a newer schema, which is usually fine (a new column the old code
ignores) and occasionally not (a renamed column the old code still reads).
Migration 150 renamed a column, so it is a real risk, not a hypothetical one.
If a schema change is the problem, the fix is a new migration forward.

---

## Administering it safely

Do not open a port for anything except 80 and 443.

For shell and database access, put the server on a [Tailscale](https://tailscale.com)
network:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up --ssh
```

Then close SSH to the public internet entirely:

```bash
sudo ufw default deny incoming
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

You reach the box over the Tailscale address from your own devices. Port 22
stops existing as far as the internet is concerned, which removes the single
most-scanned service on any server. Nothing in Sentinel depends on this - it
is a property of the machine, not the application - but it is the difference
between a box that gets probed thousands of times a day and one that does not.

---

## When something is wrong

**Caddy cannot get a certificate.** Almost always DNS. Check `dig +short
your.domain` resolves here, and that ports 80 and 443 are open. Let's Encrypt
rate-limits to 5 certificates per week for the same set of names, so do not
loop on restarts; read `docker compose logs caddy` and fix the cause. The
`caddy_data` volume is what keeps a certificate across restarts, so never
`down -v` casually.

**`migrate` exits non-zero and the app never starts.** That is the design.
Read `docker compose logs migrate`; the failing migration is named. Fix it,
then `docker compose up -d` again. Do not start the app by hand to get around
it - an app running against a half-migrated schema fails silently and later.

**The app is unhealthy but the process is running.** The container healthcheck
asks the liveness question (`/health?probe=live`), so an unhealthy container
means the process is genuinely not answering, not that the database is down.
Check `docker compose logs app`.

**`/health` says `"database":"down"`.** The app is fine and PostgreSQL is not.
The container will not be restarted for this, deliberately: restarting the app
does not fix the database. Check `docker compose ps db` and its logs.

**Everything returns 403.** Your address is blocked. The reputation system
auto-blocks after repeated violations, and it will happily do this to you if
you have been poking at honeypot paths or hammering the API:

```bash
docker compose exec db psql -U sentinel -d sentinel -c \
  "SELECT * FROM origin_reputation ORDER BY updated_at DESC LIMIT 10;"
```

`/health` keeps answering even from a blocked address, which is how you can
tell this apart from an outage.

**Port 80 or 443 already in use.** Something else is on them, usually a distro
nginx or apache. `sudo ss -lptn 'sport = :80'` names it.

---

## What this deployment does not do

Worth knowing, and worth saying out loud rather than discovering:

- **One machine.** No redundancy. If the box dies, the site is down until you
  rebuild it from the repository and the newest dump. That is a deliberate
  trade for a project of this size, not an oversight.
- **A brief gap on deploy.** Roughly two seconds while the app container is
  replaced.
- **No log shipping.** Logs live on the box. Security events are in
  PostgreSQL and survive restarts; Caddy's access log rolls at 20 MB and keeps
  five files.
- **Backups are local until you move them.** The script writes to this
  machine. Copying them off it is a step only you can take.
