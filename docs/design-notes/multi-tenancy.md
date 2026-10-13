# Multi-tenancy: built, in phases

**Status: done, Mark's explicit call.** The reasoning below is kept as
written - it is why the build went in careful, separately-committed phases
rather than all at once, not a historical curiosity. Asked directly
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
7. **Client UI - done.** `/account` (`client/07-screens/TenantAccount.tsx`),
   reached from a header menu entry that only appears when the server has
   `GITHUB_APP_CLIENT_ID`/`SECRET` configured or a tenant is already
   signed in. Composing phases 3/5/6 into one real screen surfaced small
   gaps none of them needed alone - nothing let the client ask who's
   signed in (`GET /api/tenant/me`), sign out, or check whether a BYOK
   key already existed before offering to replace it (`GET
   /api/tenant/key`) - and one sharper one: the triage route needs a
   `weakness_identity_id`, but nothing had ever returned that id to a
   client. `weaknessesFor()` now joins `weakness_identity` and
   `Finding` carries it, and `triage`, as optional fields populated only
   when a finding is read back from storage. Every tenant-auth redirect
   now lands on `/account`, which is also where it reads the
   `tenant_auth` query flag for its own sign-in-failure banner.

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

## Why it was not done, originally

Two reasons, and the second was the larger one. Kept as written because it is
the reasoning Mark overrode, not because it is still the operative answer -
see the next section for that.

The first was scope: the paste-and-upload flow already covers "let people try
it", which is what a portfolio piece needs.

The second was that hosting it makes you an operator of other people's
private source code. That is a legal and operational position, not a
technical one: retention, deletion on request, breach obligations, and a bill
in your name for strangers' audits. Those are real commitments, and the
account-deletion and billing-history handling in phases 2 and 6 exist
specifically because this reasoning was taken seriously rather than waved
off once the decision changed.

## The answer if someone asks whether others could use it

The honest version is still stronger than a bare claim of multi-tenancy,
just no longer a claim that it was deliberately left undone:

> It's built, in seven separately-committed phases, specifically because the
> alternative had a real cross-tenant leak in it: two people with
> byte-identical vulnerable code used to collide on one identity row, so one
> of them dismissing a finding silently hid it from the other, with no signal
> that it happened. Closing that took a tenant dimension through the
> fingerprint hash itself (not just a foreign key - a raw equality check
> elsewhere in the codebase didn't filter by tenant either, so the fix had to
> make two tenants' fingerprints bytewise different, not just add a column
> someone could forget to check), the budget ledger, a second GitHub OAuth
> identity kept deliberately unable to be confused with an operator's own
> session, encrypted bring-your-own-key storage, and a client screen for all
> of it. Account deletion is a real `DELETE`, not a flag - it cascades a
> tenant's own findings away and refuses, with a clear reason, when there is
> billing history to deal with deliberately instead of silently.

A student project claiming to be multi-tenant invites a reviewer to go
looking for exactly the bug described above. The difference now is that
there's a specific, named answer for where it was found and how it was
closed, including the one place (`review.ts`'s `suppressed()`) that still
gets an explicit tenant filter of its own precisely because the hash fix
alone was judged not reason enough to drop the belt-and-suspenders check.
