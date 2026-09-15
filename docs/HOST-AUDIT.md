# Host self-audit

Sentinel audits source code, scans other hosts, and ingests logs. The host
self-audit is the fourth thing it looks at: the machine it is running on. On a
Kali laptop or a VPS that is often the machine most worth looking at, because
it holds the provider key, the database password, and whatever ports the last
afternoon of experiments left listening.

This is the operator-facing runbook. The design lives in the module headers:
`src/server/03-detect/host/` (3.15 facts, 3.17 posture, 3.18 packages, 3.19 the
detector) and `src/server/07-routes/host.audit.ts` (7.13 the route).

## What it checks

One gather of read-only facts, then two consumers of them:

- **Posture** (`posture.ts`): sshd config (PermitRootLogin, PermitEmptyPasswords,
  PasswordAuthentication), externally bound listening ports, sensitive file
  permissions (`/etc/shadow`, Sentinel's own `.env`, SSH private keys), extra
  uid-0 accounts, and firewall state.
- **Packages** (`packages.ts`): installed pip and npm-global packages checked
  against OSV, the same advisory pipeline the lockfile scanner uses. apt/dpkg
  is deliberately excluded (see the `RESUME(host-apt-osv)` marker for why).

Every finding carries `detector = 'host'` and is ranked by expected loss, so a
host finding sorts on the same scale as a code finding.

## Enabling it

Off by default. Turn it on only on the machine you actually want audited:

```
HOST_AUDIT_ENABLED=true
```

The package check additionally needs `DEPENDENCY_SCAN=true` before any package
name is sent to OSV. With it off, the audit still runs and reports the package
check as a gap it could not complete.

Then, as an allowlisted operator (a signed-in human, never a service token):

```
POST /api/host/audit
```

## The locks

The route takes the same door-locks as `/api/scan`, for a different reason:
it sends no packets to anyone, but the report it produces - where the private
keys are, which ports face the network, the mode of `.env` - is a map an
attacker would value.

1. **rejectBearer** - no service token may ever run it.
2. **requireOperator** - a human on the allowlist, in every mode, never widened
   by public demo.
3. **HOST_AUDIT_ENABLED** - off by default.
4. **No caller input** - the audit takes no parameters. There is no string a
   request can influence, so the probe set is fixed and printable. The route
   returns that set as `probes`, even in the disabled 403, so enabling it is an
   informed choice.
5. **Read-only** - no probe writes, installs, or changes a setting. It runs as
   the server's own user and gains nothing it did not already have.
6. **Logged before it runs** - a `HOST_AUDIT_STARTED` event is written before
   the probes fire, so an audit that hangs still leaves a trace.

## Gaps are not passes

The most dangerous failure of a host audit is looking clean because it was
blindfolded: ufw needed root, pip was not installed, the socket probe was
denied. The response separates these from clean results - `findings` is what is
wrong, `gaps` is what could not be checked. A thin `findings` list next to a
long `gaps` list means "look harder", not "all clear".

`npm run doctor` warns, when `HOST_AUDIT_ENABLED` is on, about any missing probe
binary (`ss`, `dpkg-query`, `ufw`, `pip3`, `npm`) so you know which parts will
be blind before you run it, not after.

## Where it fits

The host audit is one detector among several, and an independent source from
the lockfile `dependency` scan even where the CWE matches. That independence is
what lets Phase 11 corroboration treat "the lockfile and the installed copy
both flag this" as evidence. It is also the exact shape a fifth detector (the
planned Flipper source, `docs/flipper-integration.md`) slots into unchanged.
