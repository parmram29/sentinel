# Demo access

How to show Sentinel to a prospective client without hosting it publicly.

Sentinel is not deployed to a public URL, and that is deliberate rather than a
limitation to apologise for. It holds provider API credentials, can execute
commands on its host, and fetches arbitrary URLs on request. Those are exactly
the capabilities you do not leave open on the internet attached to a personal
API key. **"Runs locally, access on request" is the correct posture for this
class of tool** - say it that way, because a client who understands the product
will recognise it as judgment rather than an excuse.

---

## The three routes

### 1. Screen share - the default

Best for most conversations. Full application, real audits, and the client can
hand you their own file to run.

```bash
npm run doctor      # confirm config before the call, not during it
npm run build
npm start           # http://localhost:3000
```

Have a payload ready. A file with a real finding in it demonstrates more in ten
seconds than any amount of narration - a hardcoded credential, an unparameterised
query, an over-permissive IAM policy.

### 2. Temporary private URL - for asynchronous review

When someone wants to click around on their own schedule. This exposes your
machine for as long as the tunnel runs, so treat it as a scheduled window with a
defined end, not a standing deployment.

```bash
cloudflared tunnel --url http://localhost:3000
```

Prints a `https://....trycloudflare.com` URL that dies when you press Ctrl-C.

Before starting a tunnel, set the demo profile below. Then:

```
TRUST_PROXY_HOPS=1              # the tunnel is one proxy hop
ALLOWED_ORIGIN=https://<the-printed-url>
```

`TRUST_PROXY_HOPS` matters: at `0` behind a tunnel every visitor appears to come
from the same address, so one person tripping a rate limit blocks everyone.

### 3. Source review

The security review, the cost model, and the reasoning behind both are the most
persuasive artefacts here - more than the UI. Grant repository access per
request and point at:

- `docs/COST-MODEL.md` - complexity analysis, budget algorithm, unit economics
- `npm run model` - the runnable cost sandbox
- The pull request history - each change carries its reasoning and its measured result

---

## The demo profile

Configuration for an instance someone else will touch. The point is that it can
be handed over without exposing the host it runs on.

```bash
PUBLIC_DEMO=true                # no account needed - a visitor should not have to sign up
ENABLE_CLI_EXECUTION=false      # command execution off; never expose this
PUBLIC_DAILY_BUDGET_USD=1.00    # bounded spend even if the link is shared onward
MONTHLY_BUDGET_USD=10.00        # hard ceiling across everything
PUBLIC_MAX_PAYLOAD=50000        # bounded per-request cost
NODE_ENV=production             # serves the built bundle, tightens CSP
ALLOWED_OPERATORS=you@example.com
```

What this gives a visitor: audits and URL scans, with no login. What it does not
give them: command execution, your cost figures, or an unbounded bill. Cost
detail is served only to allowlisted operators, so a client sees the tool without
seeing your margins.

Verify before sharing:

```bash
npm run doctor
npm start
```

The banner should read `Public demo : ON` and `CLI execution : disabled`.

---

## Talking points that land

Lead with the reasoning, not the feature list. The things worth surfacing:

**The exploit chain.** Two separate findings - a bypassable command allowlist and
open signup - combined into remote code execution reachable by anyone who
registered. Finding either alone is ordinary; noticing they compose is the part
worth showing.

**The secret in the bundle.** A passphrase guarding the security dashboard was
prefixed `VITE_`, so the build inlined it into the public JavaScript. A good
illustration that "we require a password" and "the password is secret" are
different claims.

**Cost as an engineered property.** Model selection is logarithmic in payload
size, a governor steps down a tier rather than failing when budget runs short,
and admission is decided on worst-case cost so the ceiling cannot be overshot.

**The measurement that came back negative.** The budget governor produced 402
audits against 401 without it - a 0% throughput gain, documented as insurance
rather than an optimisation. Volunteering a result that undercuts your own design
is usually what convinces a technical client the rest of the numbers are real.

---

## Before any demo

- [ ] `npm run doctor` passes
- [ ] `npm run build` is current - a stale `dist/` serves yesterday's UI
- [ ] A payload with a real finding is ready to paste
- [ ] For a tunnel: `TRUST_PROXY_HOPS=1`, `ALLOWED_ORIGIN` set, budgets confirmed
- [ ] Log out and back in if `ALLOWED_OPERATORS` changed - tokens predate the change
- [ ] Kill the tunnel when the window closes
