# Network scanning

This turns Sentinel from a code auditor into something that sends packets to
other machines. Read the first section before switching it on.

---

## The part that is not about software

**Port scanning a host you do not own or have written permission to test can
be a criminal offence.** In the UK that is the Computer Misuse Act 1990; in
the US, the CFAA. "It was for my coursework" is not a defence, and a scan
leaves your IP address in somebody's logs.

The realistic way this goes wrong is not malice. It is `192.168.1.1` typed as
`19.216.8.1`, which belongs to somebody else and is scanned before you notice.

So the default is that **only your own network is scannable**, and reaching
anything else takes a deliberate line in `.env`. That is an allowlist rather
than a confirmation dialog on purpose: a dialog does not catch a typo.

Legitimate targets for a capstone:

- machines on your own LAN, including VMs on your own laptop
- a VPS you pay for
- a lab you have signed up to, where the terms permit scanning (HackTheBox,
  TryHackMe, and similar, within their own ranges)
- `scanme.nmap.org`, which nmap operates specifically to be scanned

---

## Switching it on

```
SCANNING_ENABLED=true
```

On Kali the tools are usually already there. If not:

```bash
sudo apt install nmap nikto
```

The startup banner will say so, and warn:

```
[Sentinel] Net scanning    : ENABLED (operators only)
[Sentinel] ! Network scanning is ON. Private ranges only. Scan only what you
own or are authorised to test.
```

To permit something outside your own network:

```
SCAN_ALLOWED_TARGETS=10.10.11.0/24,my-vps.example.com
```

Entries may be an address, a hostname, or a CIDR block. The banner prints them
at startup so a widened boundary is visible on every start rather than only on
the day it was widened.

---

## Using it

```bash
curl -s -X POST http://127.0.0.1:3000/api/scan \
  -H 'content-type: application/json' \
  -b cookies.txt \
  -d '{"tool":"nmap","profile":"quick","target":"192.168.1.10"}'
```

It needs an operator session. A bearer token cannot reach it, whatever scopes
it carries.

| tool | profile | what it does | timeout |
|---|---|---|---|
| nmap | `discover` | is the host up, no ports touched | 60s |
| nmap | `quick` | top 100 ports with service versions | 300s |
| nmap | `full` | all 65535 TCP ports | 1800s |
| nikto | `web` | default web server checks | 900s |

**You cannot pass flags.** A request names a tool and a profile, and the
server builds the command. That is the whole security design, and the next
section explains why it had to be.

---

## Why you cannot pass flags

The route this replaces took a command string and checked it against an
allowlist of prefixes. That model could not be extended to nmap, because
nmap's own flags are the exploit:

```
-oN /etc/cron.d/x     write attacker-chosen content to any path
--script <anything>   run NSE, which is a Lua engine
--script-args         pass arguments into that engine
-iL /etc/shadow       read a file and treat its lines as targets
```

Every one of those is a legitimate nmap invocation. No prefix check survives
it, because the tool *is* a scripting host.

So the caller names a tool and a profile, and the argument vector comes from a
fixed template in `src/server/03-security/scanners.ts` with exactly one
substitution: the target. The set of commands this machine can run is
therefore finite, small, and listable.

**A bug was found in the old allowlist while doing this.** The check was
`command === allowed || command.startsWith(allowed + " ")`, so every entry
permitted arbitrary trailing arguments:

```
cat package.json ../../.env      was allowed
cat package.json /etc/passwd     was allowed
ls -la /root                     was allowed
```

No shell is involved, so the metacharacter guard never fired; `execFile`
simply handed the extra arguments to a program happy to accept them. `cat`
with a second filename is an arbitrary file read of the machine holding
`QWEN_API_KEY` and `DATABASE_URL`. It had never bitten anybody because CLI
execution is off by default, and it was found on the way to turning that class
of feature on. The allowlist now matches exactly.

---

## The six locks

1. **requireOperator** - a signed-in human on the allowlist, in every mode.
2. **rejectBearer** - no service or MCP token, whatever its scopes.
3. **SCANNING_ENABLED** - off by default.
4. **The profile must exist** - an unknown tool is a refusal and a strike, not
   a 404.
5. **The target** - one host, resolved, on a permitted network.
6. **execFile with an argument array** - no shell exists to inject into.

The scanner also runs with `env: { PATH }` and nothing else, so a tool that
dumps its environment on a crash finds no keys there.

---

## What the target check actually does

A hostname is not a target, it is a question whose answer can change. So a
name is resolved and **every** address it returns is checked - one public
answer among four private ones refuses the whole target, because a scanner
given a name picks an address itself.

Some things can never be scanned, even if you allowlist them:

```
169.254.169.254   the cloud metadata service
169.254.0.0/16    link-local
0.0.0.0/8         not a routable host
224.0.0.0/4       multicast
```

The metadata service is the important one. It serves credentials to anything
that can reach it, with no authentication, and it is link-local so a naive
"is it private" check waves it through.

Ranges are refused entirely. `192.168.1.0/24` is a legitimate nmap target and
an illegitimate one here, because a range is how one typo becomes 254 scans.

---

## What the findings mean

Scan results become ordinary findings, ranked by expected loss alongside
everything else. Two things are worth knowing about how they are rated.

**nmap findings are `certain`.** A TCP handshake completed, so the port is
open. That is the same class of evidence as an AWS key matching a published
issuer prefix. What is *not* certain is the interpretation - "Redis is open"
is observed, "this is exploitable" is not, and nothing claims it.

**nikto findings are `probable`.** Nikto reports what might be there based on
paths and headers, and a large fraction of any run is wrong. Treating its
output as fact because it came from a program rather than a language model
would be the same mistake in a different hat. They are discounted in the
ranking and cannot block a merge.

**The scanner detector's reliability is a placeholder**, at one confirmed case
and a lower bound of 0.207. Every other detector's number was measured against
a labelled corpus; this one has never been run against anything, because there
is no corpus of hosts with known-correct answers. `RESUME(scanner-evidence)`
records what building one would take. Until then a scanner finding ranks
*below* a measured model finding, which is the right default for something
nobody has established the accuracy of.

---

## Before you trust the first real scan

The parsers were written against the documented output formats, not against
captured output, because neither tool is installed in the environment they
were written in. `RESUME(scan-fixtures)` records this.

So on your first scan of a host you know has services open:

```
"summary": { "hostUp": true, "openPorts": 3, "parsed": 3 }
```

**If `openPorts` is 0 on a host you know is running things, the parser is not
matching your nmap's output.** That is why the count is reported and why the
raw output comes back in the response: a parser that has silently stopped
matching looks exactly like a clean host, which is the worst failure mode a
security tool has.
