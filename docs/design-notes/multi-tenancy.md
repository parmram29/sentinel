# Multi-tenancy: being built, in phases

**Status: in progress, Mark's explicit call.** The reasoning below is kept
as written - it is why the build is going in careful, separately-committed
phases rather than all at once, not a historical curiosity. Asked directly
whether to build this for real after reading this note, Mark chose to
override its own recommendation ("Why it was not done", below) and build
it, with both payment models from point 6 rather than picking one.

## Phase status

1. **Tenant table, tenant-scoped fingerprinting - done.** `tenant`, keyed on
   GitHub's numeric user id (point 1 below); `tenant_id` on
   `weakness_identity`/`inspection`, the composite unique index created
   before the old constraint was dropped (points 2-3 below). Closed
   `RESUME(multi-tenant-identity)` in `02-data/fingerprint.ts`. Found and
   fixed an unrelated, pre-existing bug along the way: `fingerprintOf()`'s
   `.join(" ")` had been joining on a literal NUL byte since the file's
   first commit, invisible to every tool that displayed it as a space;
   `scripts/recompute-fingerprints.ts` re-derives every stored value for
   real rather than accepting a silent triage-history reset.
2. **Tenant budget scope (point 4), both payment models (point 6) -
   done.** `tenant_id` on `spend_window`, `RESTRICT` not `CASCADE` (billing
   history is dealt with deliberately, never cascaded away); a
   `tenant_monthly` scope used two different ways depending on who pays,
   decided by the caller in `acquireBudget()` rather than by anything in
   the schema. Closed `RESUME(multi-tenant-ledger)` in
   `06-ai/budget-store.ts`.
3. **Tenant identity: GitHub OAuth sign-in - done.** A second, independent
   identity system (`tenant_access_grant`, `05-auth/tenant-session.ts`,
   its own `sentinel_tenant_session` cookie, `requireTenant`) deliberately
   sharing no code with the operator's - distinct from the existing
   GitHub App installation flow, which authenticates the App, not a
   person. Reuses the App's own Client ID/Secret rather than registering
   a second OAuth App.
4. **Bring-your-own encrypted key - done.** AES-256-GCM under a new
   `TENANT_KEY_ENCRYPTION_KEY`, the application-level encryption key
   point 6 called for. `anthropicClientWith`/`qwenClientWith` in
   `providers.ts` build a fresh, non-memoized client per call - the
   existing `anthropicClient()`/`qwenClient()` are singletons keyed on
   the operator's own key, which would have let one tenant's client leak
   into another's concurrent audit. `POST`/`DELETE /api/tenant/key` set
   or clear it; never wired into the real audit route yet (phase 5).
5. **Wiring into the real audit route, history, triage - done.**
   Composing phases 1-4 surfaced a real gap neither caught alone:
   `acquireBudget`'s model choice used to walk the operator-key-filtered
   `MODEL_LADDER` regardless of who was asking, which breaks for a BYOK
   tenant whose provider the operator never configured a key for. Fixed
   with `defaultModelFor(provider)` and a `TenantBudget` discriminated
   union that makes a BYOK call name its provider outright, bypassing
   the operator's downgrade ladder entirely (it exists to protect the
   operator's budget, which is not what a BYOK call spends). `GET
   /api/tenant/history` and `PATCH /api/tenant/weakness/:id/triage` are
   new; the triage route is scoped to `false_positive`/`accepted` only.
6. **Account deletion, `CASCADE`/`RESTRICT` in practice (point 5) -
   done.** `DELETE /api/tenant/account` tries a real delete; a tenant
   with billing history hits the `RESTRICT` and gets a clear 409 rather
   than a silent failure, but is signed out immediately regardless
   (`deleted_at` is set before the delete is even attempted). The
   archival tool for billing history itself is still explicitly out of
   scope - nothing needs it yet.
7. **Client UI - pending.**

## The question that led here

Should other people be able to scan their own repositories through a hosted
Sentinel?

## The three ways that could work, and only one needs tenants

| Flow | What it needs | Tenants? |
|---|---|---|
| **Paste or upload code** | nothing new | **no** |
| Sign in with GitHub, scan on demand | OAuth, repo picker | yes, if results persist |
| GitHub App, automatic PR reviews | App registration, JWT, installation tokens | yes |

The first already works. `PUBLIC_DEMO=true` lets an anonymous visitor audit a
payload, capped by `PUBLIC_DAILY_BUDGET_USD`. Nothing is attributed to them
and nothing persists against their name, which is exactly why it needs no
tenant dimension.

**Tenants only become necessary when results persist across visits.** The
moment a finding is stored *for a person* and they can act on it, the system
needs to know whose it is.

## The defect that would appear the moment it did

This is the part worth keeping, because it is not obvious and it is severe.

`weakness_identity.fingerprint` is **globally unique** (migration 180). The
fingerprint is a hash of the category, the normalised file path and the
normalised offending code. **It contains nothing about who owns the code.**

So two users who both have `src/db.js` containing

```js
db.query("SELECT * FROM users WHERE id = " + id)
```

produce the **same fingerprint** and therefore the **same identity row**. That
is not a contrived collision; it is close to the most copied vulnerable line
on the internet.

Then:

1. User A reviews it, decides it is a false positive in their codebase, and
   dismisses it.
2. The dismissal is written to the shared identity row.
3. User B scans their repository. The lookup finds
   `triage = 'false_positive'` and silently drops the finding.
4. **User B is told their code is clean.**

A stranger's judgement about a different codebase suppressed a real finding,
and nobody involved is aware of it. For a security tool that is the worst
category of failure: not a wrong answer, a *reassuring* one.

The same shape applies to the budget. `spend_window` has one
`service_monthly` row, so the first visitor with a large repository spends
the month's ceiling and everybody afterwards, operator included, is refused.

## What building it would involve

Roughly a day for the schema, more for the rest:

1. **A `tenant` table**, keyed on GitHub's numeric user id rather than the
   login. A login can be changed, and can later be claimed by someone else, so
   keying on it means a renamed account loses its history and a reused name
   inherits a stranger's.
2. **`tenant_id` on `weakness_identity`, `inspection` and `spend_window`**,
   with the fingerprint uniqueness becoming `(tenant_id, fingerprint)`. Use
   `NULLS NOT DISTINCT` (PostgreSQL 15+), or the self-hosted case, where
   tenant is NULL, loses the uniqueness guarantee that migration 180 exists
   to provide.
3. **Create the new unique index before dropping the old constraint.** The
   reverse order leaves a window where duplicate fingerprints can be
   inserted, and windows get hit.
4. **A `tenant_monthly` budget scope**, with a CHECK that a tenant scope names
   a tenant and an operator scope does not. Otherwise a `tenant_monthly` row
   with a NULL tenant is a budget belonging to nobody that anybody can spend
   from. The atomic `UPDATE` from migration 110 is reused unchanged: it
   already guards a ceiling correctly, it just guards a per-person one.
5. **`ON DELETE CASCADE` for findings, `RESTRICT` for the ledger.** Deleting
   an account must remove that person's vulnerable code, not anonymise it into
   the operator's space. Financial history stays until dealt with
   deliberately.
6. **Decide who pays.** Either a per-tenant quota, or bring-your-own provider
   key stored encrypted, or both. A key belonging to somebody else, sitting in
   a column readable from any database dump, would be indefensible in a tool
   whose purpose is finding that exact mistake in other people's code.

## Why it was not done

Two reasons, and the second is the larger one.

The first is scope: the paste-and-upload flow already covers "let people try
it", which is what a portfolio piece needs.

The second is that hosting it makes you an operator of other people's private
source code. That is a legal and operational position, not a technical one:
retention, deletion on request, breach obligations, and a bill in your name
for strangers' audits. Those are real commitments, and taking them on for a
capstone demonstration is a poor trade.

## The answer if someone asks whether others could use it

The honest version is stronger than a claim of multi-tenancy:

> The pieces are there, and I chose not to. The moment a second person's
> findings share a fingerprint space with mine, one of us dismissing an issue
> hides it from the other, and there is no signal that it happened. Closing
> that means a tenant dimension through the ledger and the identity table, and
> a decision about whose API key pays. I scoped it out rather than shipping a
> cross-tenant leak, and the schema is designed so adding it later is a
> migration rather than a rewrite.

A student project claiming to be multi-tenant invites a reviewer to go looking
for exactly the bug described above.
