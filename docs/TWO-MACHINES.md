# Running Sentinel across two machines

Kali runs it, the Mac talks to it. Or the reverse. Either way the moving parts
are the same three: where it listens, how the client authenticates, and
whether the traffic between them is readable.

`docs/PORTABILITY.md` covers installing on Kali. This is the wiring between
the two boxes.

---

## Check before you debug

```bash
npm run reach
npm run reach -- --url http://192.168.1.50:3000
```

Connecting a second machine fails in four places and from the client they all
look identical - a request that does not come back:

1. nothing is listening
2. listening, but only to itself (`HOST`)
3. a firewall dropped it
4. reachable, authenticated, and the token was refused

Each has a different fix. `reach` walks them in order and stops at the first
failure, so the output names one thing to do.

---

## Where it listens

```
[Sentinel] Bound to        : 0.0.0.0 (every interface)
[Sentinel] Reachable at    : http://192.168.1.50:3000
```

**The default is every interface, which is wider than most people expect.**
Loopback, ethernet, wifi. On a laptop joined to a university network, the
application is reachable by everyone else on it, and the login form is served
over plain HTTP.

That default is kept because changing it would break Docker: inside a
container, binding to `127.0.0.1` binds to the *container's* loopback, so the
published port maps to nothing and the service is unreachable with no error to
explain it. A safer default for laptops would be a silent breakage for
deployments.

So the banner names the addresses instead. "Reachable on 192.168.1.50" is a
more useful sentence than "binds to all interfaces", and it is the same
sentence.

```
HOST=127.0.0.1
```

That is the right setting on a network you do not control. Then use a tunnel.

---

## The recommended path: an SSH tunnel

```bash
ssh -N -L 3000:127.0.0.1:3000 mark@192.168.1.50
```

Leave it running. On the Mac, `http://localhost:3000` is now the Kali box's
Sentinel, and:

- **the traffic is encrypted**, so the session cookie and every audited file
  are not readable by anybody else on the network
- **no firewall change is needed**, because it rides the SSH port you already
  allow
- **`HOST=127.0.0.1` stays set** on Kali, so nothing but the tunnel can reach it
- **the browser is happy**, because it is talking to localhost - no
  certificate warnings, and `Secure` cookies are not required

This is genuinely the least work as well as the safest, which is unusual
enough to say plainly. Do this one.

To keep it up without a terminal window:

```bash
ssh -f -N -L 3000:127.0.0.1:3000 mark@192.168.1.50
```

---

## If you want it on the LAN directly

Sometimes you want the Kali box reachable from a phone, or to demo it without
explaining a tunnel. Then:

```
HOST=0.0.0.0
```

```bash
sudo ufw allow from 192.168.0.0/16 to any port 3000
```

Scope the firewall rule to your own network, not `allow 3000` - the second
form opens the port to whatever network you join next, including the coffee shop.

**Understand what you have accepted.** Over plain HTTP on a shared network,
anybody on it can read the session cookie as it goes past and use it. Not
theoretical, not difficult: it is a cookie in a header in cleartext. Acceptable
on a home LAN you control, not on university wifi.

### If you want TLS on the LAN

The compose stack has Caddy in it already. Caddy will issue an internal
certificate with no Let's Encrypt involvement:

```
sentinel.local {
    tls internal
    reverse_proxy app:3000
}
```

Your browser will not trust it until you install Caddy's local root, which
Caddy prints the path to on first run. **This is more work than the tunnel and
buys the same thing.** Worth it only if several people need access, or you
want a screenshot with a padlock in it.

---

## Tokens, and the thing that catches everybody

```bash
npm run token -- --mint --label "mac" --scopes audit:run,audit:read
```

**Mint it on the machine running Sentinel.** Tokens live in that server's
PostgreSQL, so one minted on the Mac is meaningless to a Sentinel running on
Kali - the row simply is not there. `reach` reports this case specifically,
because the symptom is a 401 that looks like a typo.

Then on the client, in `.env`:

```
SENTINEL_API_URL=http://127.0.0.1:3000
SENTINEL_TOKEN=whatever-was-printed
```

`127.0.0.1` because the tunnel makes the remote server local. Without a
tunnel, the Kali box's address.

**The token is a bearer credential**: whoever holds it is the caller, with no
second factor. It never goes in git, and it is printed once.

### What a token cannot do

No scope permits command execution or scanning, and there are three
independent locks on that:

- no scope exists for it
- `rejectBearer` refuses bearer tokens at the door on `/api/execute` and
  `/api/scan`
- a `CHECK` constraint in migration 140 refuses to store a token claiming one

An agent holding a long-lived credential and deciding on its own to run a
shell command or scan a network is the failure that boundary exists to
prevent. Scanning stays operator-only, behind a human login, on the machine
itself.

---

## The MCP server

With the tunnel up and a token minted, Claude on the Mac can call the Kali
box's Sentinel. In your MCP client configuration:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "npx",
      "args": ["tsx", "/Users/mark/sentinel/src/mcp/index.ts"],
      "env": {
        "SENTINEL_API_URL": "http://127.0.0.1:3000",
        "SENTINEL_TOKEN": "the-token"
      }
    }
  }
}
```

It speaks stdio, so it runs as a subprocess on the Mac and listens on no port.
It still authenticates every call with the token, so requests are scoped, rate
limited and budgeted exactly like any other client's.

Check it works before wiring it in:

```bash
npm run reach
```

---

## Which machine should run it

**Kali**, for a capstone. Two reasons that matter.

The scanners are there already and running the auditor on the security distro
is the demonstration. And the database, the budget ledger and the finding
history live wherever the server does, so putting it on the machine you will
demo from means the history you show is the real one rather than a fresh
database with three rows in it.

Keep developing on the Mac. Push, pull on Kali, restart. The `.env` files are
gitignored and stay different on each machine, which is correct: they hold
different database URLs and, if you enable it, different scanning permissions.

---

## What breaks if you skip a step

| Symptom | Cause |
|---|---|
| `ECONNREFUSED` from the Mac | `HOST=127.0.0.1` on Kali with no tunnel, or the server is not running |
| connection times out | firewall dropping it - `ufw allow from` your LAN, or use a tunnel |
| `ENOTFOUND kali.local` | mDNS. Install `avahi-daemon` on Kali, or use the address |
| 401 with a token you just minted | minted on the wrong machine - tokens live in the server's database |
| login works, then every page denies you | your email is not in `ALLOWED_OPERATORS` on that machine |
| `/api/scan` 403 with a token | correct and deliberate. Scanning is operator-only, never bearer |
