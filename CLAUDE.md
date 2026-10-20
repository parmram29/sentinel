# Working on Sentinel

This file loads automatically each session. It is the standing brief so the
rules below do not have to be repeated. Read it before making changes.

## What Sentinel is

An AI-assisted security auditing platform: four detectors (language model,
secret scanner, dependency checker, host/scanner) merge into a report ranked
by expected loss. TypeScript, React 19, Express, PostgreSQL 16. The server
lives in `src/server/` as numbered modules; the client in `src/client/`. The
directory listing is the table of contents, and every module header explains
when you would edit that file.

An escalation path from scanner toward SIEM is under way; see
`docs/SIEM-ESCALATION.md`. It does not replace the scanner - the scanner
becomes one detector among many.

## Non-negotiable rules

- **Author.** Commits are authored `Mark Ramcharran
  <markramcharran2002@gmail.com>`. The harness appends its own
  `Co-Authored-By` and `Claude-Session` trailers; leave those as the harness
  sets them and add nothing they omit.
- **No AI watermarks anywhere in the repo or in GitHub artifacts.** No em
  dashes, en dashes, curly quotes, ellipsis characters, non-breaking spaces,
  or the multiplication sign. Plain ASCII: `-`, `"`, `...`, `x`. This is
  checked before every commit.
- **Never push without explicit confirmation.** Run the checks below and say
  what changed and why, then STOP and wait for Mark to say push. Committing
  locally is fine; pushing is not, until confirmed each time. Do not push
  speculative work.
- **Small commits, frequent.** One focused change per commit. Do not let a
  branch accumulate dozens of commits before a merge - reconcile with `main`,
  land a small PR, repeat. PR #18 (the big catch-up) was the one allowed
  exception.
- **Secrets never enter the browser bundle.** Never prefix a server secret
  with `VITE_` - Vite inlines every `VITE_` value into the public bundle.
- **API keys never appear in chat.** They exist only in `.env` on the
  machine that runs the server.
- **Command execution and scanning are never available to anonymous or
  public users, in any mode.** They require an allowlisted operator session.
- **The operator email is `markramcharran2002@gmail.com`.**

## Before every commit

```bash
npm run lint          # tsc --noEmit
npx vitest run        # the unit suite; add DATABASE_URL for the integration tests
```

Both must pass. If a `RESUME(...)` marker was added or removed, also run
`npm run resume -- --write` and commit the regenerated `docs/RESUME.md` - a
test pins the file to the markers.

## House style the code already follows

- Module headers say WHAT the file does and WHEN you would edit it.
- Comments explain why a decision was made, often naming the bug that forced
  it. Match that density; do not strip it.
- Tests state their own premise rather than depending on the filesystem or on
  run order. Prefer a real HTTP server or a real database over a stub.
- A check that did not run must never look like a check that passed.
- Unfinished work is marked in the source with `RESUME(...)`, not left
  silent.

## The branch

Development is on `claude/sentinel-config-check-cc839w`. Push there; open a
draft PR if none is open.

## Current state

- 1016 tests (220 need a database and skip without `DATABASE_URL`) - 796
  pass without one. **Now actually run against a real Postgres** - this
  cloud sandbox still cannot provision DB credentials, but Mark set up
  `sentinel_dev` on the Mac and ran the full suite for real. It found
  four real problems a no-database run structurally cannot catch (one of
  them a genuine production bug, migration 300, below) - all four fixed
  and pushed. A final clean confirmation run against the real database is
  the one thing still outstanding; everything else the sandbox-only runs
  were qualifying with "compiles and the parts that never touch the
  database pass" can now drop that caveat once that last run comes back
  green.
- **Multi-tenancy phase 1 (schema foundation) is done:
  `RESUME(multi-tenant-identity)` closed.** `weakness_identity.fingerprint`
  used to contain nothing about who owns the code, so two tenants with
  byte-identical vulnerable lines collided on one identity row - one
  dismissing it would silently hide it from the other. Already true
  today between strangers on the public demo, not just a future risk:
  `auditRoute` persists an inspection row whenever a database is
  configured, `PUBLIC_DEMO` or not. `db/migrations/250_tenant.sql` adds
  a `tenant` table keyed on GitHub's numeric user id (not login - logins
  get renamed and reused); `260_tenant_scoping.sql` adds `tenant_id` to
  `weakness_identity`/`inspection` (`ON DELETE CASCADE`) and replaces
  `uq_weakness_identity_fp` with a composite `(tenant_id, fingerprint)`
  index using `NULLS NOT DISTINCT`, created before the old constraint is
  dropped so there is never a window with no uniqueness guarantee.
  `fingerprintOf()` now salts by tenant, but only when one is present -
  a NULL-tenant fingerprint is unchanged, so the feature alone needed no
  recompute. **A separate, pre-existing bug surfaced while editing that
  exact function: `.join(" ")` had been joining on a literal NUL byte
  instead of a space since the file's first commit** - invisible to
  every editor and to tsc/eslint (a NUL is a legal JS string character),
  real enough that git diffed the file as binary. Never corrupted
  anything, but every stored fingerprint used that separator, so fixing
  it (done now, Mark's call: fix and recompute rather than leave it or
  accept a silent history reset) moves all of them at once -
  `scripts/recompute-fingerprints.ts` re-derives each one for real from
  its own recorded fields, dry-run by default.
- **Multi-tenancy phase 2 (budget) is done: `RESUME(multi-tenant-ledger)`
  closed.** `spend_window` had one `service_monthly` row - the whole
  service's ceiling. A tenant needs their own slice beside it, and the
  two payment models Mark chose ("both, tenant's choice") need that slice
  to mean different things: a per-tenant quota where the operator's key
  still pays (the global ceiling must ALSO hold, or a tenant could spend
  the whole month alone), versus bring-your-own-key where the tenant's
  key pays and the operator's ceiling is never touched at all.
  `db/migrations/270_tenant_budget.sql` adds `tenant_id` to
  `spend_window` (`ON DELETE RESTRICT` - billing history is never
  cascaded away, unlike 260's findings), widens the scope `CHECK` to add
  `'tenant_monthly'`, adds a `CHECK` that a `tenant_monthly` row names a
  tenant and every other scope does not, and - same create-before-drop
  ordering as 260 - replaces `uq_spend_window_period` with a composite
  `(scope, period_label, tenant_id)` constraint before dropping the old
  one. `budget-store.ts`'s `holdSpend`/`chargeSpend`/`releaseSpend`
  already took `scope` as a plain parameter, so the lifecycle itself did
  not change - only a `tenantId` threaded through, and `remainingUsd` now
  takes one too (it was silently wrong for any scope with more than one
  tenant row, picking an arbitrary one). `budget.ts`'s `acquireBudget`
  gained a third branch: a per-tenant-quota call holds `service_monthly`
  AND `tenant_monthly`; a bring-your-own-key call holds only
  `tenant_monthly`, whose ceiling there is a rate-limit guard, not a cost
  control, since it is not the operator's money. New tests cover both
  branches and re-prove the original concurrent-hold race safety against
  the new `tenant_id` predicate specifically.
- **Multi-tenancy phase 3 (tenant GitHub OAuth sign-in) is done.** A
  tenant is a person with no Sentinel session yet, not an operator
  linking an existing one to a GitHub App installation (that is
  `github-setup.ts`, unchanged) - so this is a second, independent
  identity system, deliberately not sharing a line of code with
  `session.ts`/`access_grant`: `db/migrations/280_tenant_access_grant.sql`
  mirrors `access_grant` (060) but FK'd to `tenant_id` with `ON DELETE
  CASCADE` (a dangling credential for a gone tenant has no value and real
  danger, the same reasoning `access_grant` itself gives); `05-auth/
  tenant-session.ts` mirrors `session.ts` with its own cookie
  (`sentinel_tenant_session`) so an operator who also tries the public
  demo never has one sign-in silently clear the other; `requireTenant` in
  `access.ts` sits alongside `requireOperator`, never replacing it.
  `07-routes/tenant-auth.ts` is the actual OAuth round trip - reuses the
  existing GitHub App's own Client ID/Secret (no second App registration;
  `GITHUB_APP_CLIENT_ID`/`GITHUB_APP_CLIENT_SECRET` now in `.env.example`
  beside `GITHUB_APP_ID`), never passes `redirect_uri` (the App's
  configured Callback URL is used instead, same "configure it once in
  GitHub's UI" convention `githubSetupRoute`'s Setup URL already
  follows), and - the one genuinely non-obvious detail - the CSRF state
  cookie is `SameSite=Lax`, not `Strict` like every other cookie here,
  because the callback arrives as a cross-site redirect FROM github.com
  and a `Strict` cookie would not survive that, failing every sign-in's
  own CSRF check. A tenant found `deleted_at`-tombstoned on sign-in is
  turned back (`?tenant_auth=pending_deletion`), not silently reactivated
  - only a deliberate operator archival step (a later phase) clears that.
  New `GITHUB_WEB_URL` env override (beside the existing `GITHUB_API_URL`)
  made the whole flow testable against a real local server standing in
  for both `github.com` and `api.github.com` - `tenant-auth.test.ts`
  covers the full round trip, including a real CSRF-mismatch rejection
  and the pending-deletion turn-back, DB-gated tests skipping cleanly
  without `DATABASE_URL` the same as everywhere else.
- **Multi-tenancy phase 4 (bring-your-own-key storage and wiring) is
  done.** The first secret in this codebase that must be recoverable,
  not hashed - a provider key has to be sent to the provider in full on
  every call, unlike a password or session token. `db/migrations/
  290_tenant_provider_key.sql` adds nullable `provider`/`encrypted_key`/
  `key_added_at` to `tenant`; `05-auth/tenant-keys.ts` is AES-256-GCM
  (AEAD, so a tampered row fails loudly instead of decrypting into
  garbage sent to a provider as someone's key), packed as one `bytea`
  (iv + authTag + ciphertext together, so the three can never update out
  of sync), under a new `TENANT_KEY_ENCRYPTION_KEY`. `POST`/`DELETE
  /api/tenant/key` (`07-routes/tenant-settings.ts`, behind
  `requireTenant`) set or clear it - the response never echoes the key
  back, not even on the request that just set it.
  The wiring that actually wanted care: `anthropicClient()`/`qwenClient()`
  in `providers.ts` are memoized singletons keyed on the OPERATOR's env
  var - caching a tenant's client there would mean the next call with no
  tenant gets a client still authenticated as that tenant, and two
  tenants' audits running concurrently would race over whose key wins
  the cache. New `anthropicClientWith`/`qwenClientWith` construct a fresh
  client every call instead, and `runAudit()` gained an optional
  `tenantClient` parameter - absent for every existing caller, which is
  why none of them needed to change. A new test proves two tenants'
  audits running at the same time each reach the provider under their
  own key, not a mix of the two - the concurrency case that would have
  silently failed with the memoized clients. Not yet wired into the real
  `/api/audit` route (that is phase 5: deciding, per request, whether a
  signed-in tenant has a stored key and threading it all the way from
  the route through `acquireBudget`'s `usesOwnKey` flag to this
  parameter) - phase 4 only had to make that wiring possible, not yet
  load-bearing.
- **Multi-tenancy phase 5 (wiring into the real audit path) is done.**
  Composing phases 1-4, mostly - but composing them surfaced two real
  gaps neither prior phase could have caught alone.
  First: `allowAnalysis` (`05-auth/access.ts`) only ever recognised an
  operator or an anonymous `PUBLIC_DEMO` visitor - a signed-in tenant is
  neither, and needed a third lane, checked before the `PUBLIC_DEMO` gate
  so a tenant is let through even when that flag is off.
  Second, and the real design gap: phase 2's `acquireBudget` picked its
  model by walking `MODEL_LADDER` regardless of who was asking -
  harmless for a per-tenant-quota call (the operator's own ladder is
  exactly right there), wrong for bring-your-own-key, because
  `MODEL_LADDER` is filtered by the OPERATOR's configured keys
  (`01-config/ladder.ts`), which says nothing about which provider a
  tenant brought a key for. A deployment where the operator only set
  `QWEN_API_KEY` would have had zero models in the ladder for an
  Anthropic BYOK tenant. Fixed by giving BYOK its own path entirely: a
  new `defaultModelFor(provider)` (`01-config/models.ts`, reusing the
  existing per-provider `MODEL_DEFAULTS`) picks the model outright, no
  ladder, no downgrade loop - the loop exists to protect the operator's
  budget by trying something cheaper, which has no meaning when the
  tenant is paying. `TenantBudget` became a discriminated union
  (`{usesOwnKey: false}` vs `{usesOwnKey: true, provider}`) specifically
  so a BYOK call cannot omit the provider that decision depends on.
  `audit.ts`'s route now resolves a tenant's stored key once per
  request (`tenantProviderKey`, new in `05-auth/tenant-keys.ts`) and
  reuses that one answer for both the budget decision and the
  `runAudit` call - asking twice risked two different answers if the
  key changed in between. `recordMonthlySpend` is skipped for a BYOK
  call specifically, since that counter backs the admin dashboard's
  "operator spent" figure and a tenant's own spend is not the operator's
  to report. `cachedInspection`/`recordInspection` both carry `tenantId`
  now, and `inspectionHistory()` gained a same-shaped `tenantId` filter
  alongside its existing `analystId` one - deliberately two separate
  parameters, not one shared "owner" field, because the operator-facing
  route wants "everything" by default and a tenant's own history wants
  the opposite default from the same kind of filter.
  New `GET /api/tenant/history` and `PATCH /api/tenant/weakness/:id/
  triage` (`07-routes/tenant-triage.ts`) - the first production route
  anywhere that writes `weakness_identity.triage` outside a test.
  Scoped to `false_positive`/`accepted` only (not `confirmed`/`fixed`/
  `open`, which describe an analyst's or a re-audit's judgement, not a
  tenant's own decision about their code), and the `UPDATE` itself is
  scoped to `WHERE weakness_identity_id = $1 AND tenant_id = $2` - a
  cross-tenant id simply matches no row, 404 rather than 403, same
  "one message for a wrong password and a missing account" reasoning
  `auth.ts` already uses. **New `RESUME(tenant-triage-attribution)`
  KNOWN marker**: `triaged_by` is a FK to `analyst`, with no column that
  can name which tenant made a triage call - left `NULL` rather than
  invented, honestly marked rather than silently dropped, low stakes
  today since there is only one identity per tenant account to lose
  attribution between.
  Still pending per `docs/design-notes/multi-tenancy.md`'s seven-phase
  plan: client UI.
- **Multi-tenancy phase 6 (account deletion) is done.** `DELETE
  /api/tenant/account` tries a real `DELETE FROM tenant`, not a
  soft-delete flag - 260/270 built `ON DELETE CASCADE` for findings and
  `ON DELETE RESTRICT` for billing history exactly so this could work
  without a manual archival step for the common case. A tenant with no
  spend history deletes cleanly in one call, findings gone with them. A
  tenant with real billing history hits the `RESTRICT` and the statement
  fails outright - caught (`err.code === '23503'` matched against the
  specific constraint name, not just the generic violation code) and
  turned into a 409 naming why, not swallowed.
  `deleted_at` (250) is set BEFORE the delete is even attempted, not
  after it fails - a tenant who asked to leave is signed out immediately
  either way, because `resolveTenantSession` already refuses a session
  for a `deleted_at`-tombstoned tenant regardless of whether the row
  itself could be removed. Building the actual archival tool for billing
  history remains explicitly out of scope, per the original design
  doc - nothing in the backlog needs it yet, since no real tenant has
  spent anything.
- **Multi-tenancy phase 7 (client UI) is done - all seven phases of
  `docs/design-notes/multi-tenancy.md`'s plan are now closed.** A new
  `/account` screen (`src/client/07-screens/TenantAccount.tsx`), reached
  from the header's "Account" menu entry, which only appears when
  `runtime.ts`'s new `tenantAuthEnabled` flag is true or a tenant is
  already signed in - a deployment that never set
  `GITHUB_APP_CLIENT_ID`/`SECRET` shows nothing new in the UI at all.
  Composing phases 3/5/6 for a real screen surfaced three small, genuine
  gaps none of them needed alone: nothing let the client ask "is anyone
  signed in as a tenant right now" (new `GET /api/tenant/me`, mirroring
  `auth.ts`'s `meRoute` exactly, same cookie-can't-be-read-by-JS reason),
  nothing signed a tenant out (new `POST /api/tenant/logout`), and
  nothing reported whether a BYOK key was already on file without
  re-sending one (new `GET /api/tenant/key`, `tenant-settings.ts`'s own
  header comment had flagged exactly this as deferred to this phase).
  A fourth gap was sharper: the triage route
  (`PATCH /api/tenant/weakness/:id/triage`) takes a `weakness_identity_id`,
  but nothing anywhere returned that id to any client, tenant or
  operator - `weaknessesFor()` only ever selected off `weakness`, never
  joined `weakness_identity`. Fixed by joining it in and adding
  `weaknessIdentityId`/`triage` as optional fields on the shared `Finding`
  type (absent on a freshly-generated report, populated when one is read
  back from storage - the same "new field only when relevant, nothing
  existing changes" shape the tenant-salted fingerprint used in phase 1).
  `inspectionByRef` gained the same optional-`tenantId`-parameter pattern
  `inspectionHistory` already established, backing a new
  `GET /api/tenant/history/:ref` (`history.ts`) that a tenant's own
  history screen calls to expand a run into its findings before offering
  the two triage buttons. Every `tenant-auth.ts` redirect now lands on
  `/account` instead of `/` - that screen is also where the client reads
  the `tenant_auth` query flag for its own error banner (state mismatch,
  pending-deletion turn-back, OAuth failure), so a second landing place
  would have meant a second place that has to know the convention.
  Verified in a real headless browser against a real (DB-less) dev
  server this round, not just typechecked: the menu entry's visibility
  toggles correctly with/without `GITHUB_APP_CLIENT_ID` set, the sign-in
  CTA's link resolves to the right OAuth URL, and - since this sandbox
  still cannot provision Postgres - the signed-in BYOK/history/triage
  view was exercised by intercepting the three tenant API calls with
  response bodies shaped exactly like the real routes' (per their own
  tests), which is what caught that the triage-button highlight and the
  optimistic update after clicking one both render correctly. Account
  deletion (phase 6) deliberately has no button here yet - the approved
  plan's phase 7 scope was sign-in, BYOK settings, and history/triage
  only.
- **Migration 300 closes a second cross-tenant collision, found the first
  time the full multi-tenancy work ran against a real Postgres.** Mark set
  up `sentinel_dev` on the Mac and the real run (1015 tests, DATABASE_URL
  set) surfaced four problems the no-database runs could never have: two
  env-leaking tests (below), one invalid hex digit in a test's own
  fingerprint seed, and this one, the only real production bug of the
  four. `ux_inspection_cache` (090) - the partial unique index that lets
  an identical payload skip paying the provider twice - was never given a
  `tenant_id` when 260 added one to `inspection` for the finding-identity
  collision. Same bug class, different index: two different tenants
  auditing byte-identical content against the same model collided on it.
  `cachedInspection()`'s own SELECT is already tenant-scoped (phase 5), so
  the second tenant's cache check correctly missed, the provider got
  called and paid for - and then `recordInspection()`'s INSERT hit the
  global constraint and the whole request 500'd, for exactly the "two
  tenants, same code" case multi-tenancy exists to support. Fixed with
  the same create-before-drop, `NULLS NOT DISTINCT` pattern 260 already
  established: `ux_inspection_cache_tenant` on `(content_digest,
  model_name, tenant_id)`, partial on `run_state = 'succeeded'` same as
  before. `inspection.integration.test.ts` gained the positive case (two
  tenants, identical content, both cache successfully) alongside its
  existing collision test, whose error-message assertion now matches the
  new index name.
- **Two test-only bugs, not production bugs, same real run.**
  `startup.test.ts` and `app-auth.test.ts` each had a test asserting
  "no provider key/App configured" without clearing
  `PUBLIC_MODEL`/`AUDIT_MODEL`/`MODEL_LADDER` or
  `GITHUB_APP_ID`/`GITHUB_APP_PRIVATE_KEY` first - true by accident in
  every sandbox run (nothing ever had a real `.env`), false the moment a
  real operator `.env` has any of those set, which Mark's does. Both
  fixed by saving and restoring the full relevant set in
  `beforeEach`/`afterEach`, the same pattern `startup.test.ts` already
  used correctly elsewhere in the same file. A third: a test's own
  throwaway fingerprint seed was `"gg"`, hex-decoded - `g` is not a hex
  digit. One letter past the rest of the file's `aa`/`bb`/.../`ff`
  sequence.
- **The scanner detector (3.14) is measured now: `RESUME(scanner-evidence)`
  moved from BLOCKED to KNOWN.** `DETECTOR_EVIDENCE.scanner` in
  `src/lib/risk.ts` was a placeholder (1 of 1, Wilson lower bound 0.207)
  since nobody had built a corpus of hosts with known open ports. Mark set
  up Docker on his Kali box specifically for this, stood up Redis,
  PostgreSQL, memcached and Apache in containers, and scanned each with
  real `nmap -sT -sV` - `eval/scanner-corpus.json` holds the real captured
  XML, not synthetic fixtures (stronger evidence than the host corpus's
  synthetic sshd_config text, honestly noted there as a real limitation).
  Scored 4 of 4, Wilson lower bound 0.510 (`src/eval/scanner-corpus.ts`,
  EVAL 6). A test pins `DETECTOR_EVIDENCE.scanner` to the corpus result,
  the same discipline `host-evidence` already has - grow
  `eval/scanner-corpus.json` (more services, more clean cases) to raise
  the bound further; `RESUME(scanner-evidence)` stays open for exactly
  that, now in the KNOWN tier rather than BLOCKED.
- **Two RESUME markers closed: `secret-in-argv` and `github-app-push-token`.**
  `secret.ts` has a third detection tier now, alongside published-issuer and
  high-entropy: a `user:password` pair passed to curl's `-u`/`--user`
  (anchored on the flag, not the colon, so a bare `host:port` or a
  `make: Entering directory` log line never comes close - and it still has
  to clear the same entropy/ignore-list gates tier 2 uses). Scores 1.0
  precision/recall against the real labelled corpus now, up from the
  97.3% recall the marker recorded. `webhook.ts`'s push-event path reads
  file contents through `fileAtRef` with a per-installation token when the
  payload names one (same resolution `pull-request.ts` already did),
  instead of a hand-rolled `raw.githubusercontent.com` fetch with only the
  legacy `GITHUB_TOKEN` - closing the silent-404-on-a-private-repo gap for
  a multi-tenant installer. Neither `app-auth.ts` nor `webhook.ts` had any
  test coverage before this; both do now (`app-auth.test.ts`,
  `webhook.test.ts`), including making `app-auth.ts`'s API base URL
  respect `GITHUB_API_URL` the same way `client.ts`'s already did, which is
  what let `installationToken` be tested against a real local server
  instead of the real GitHub API for the first time.
  That run earned its keep: it surfaced two real bugs (below) that lint,
  typecheck, and a no-`DATABASE_URL` test run had all been reporting as
  green. If something DB-related looks subtly wrong and the usual checks
  all pass, that is a reason to doubt the checks, not the bug report - spin
  up Postgres locally and run the integration suite for real before
  assuming the code is fine.
- **SIEM Phase 1 and Phase 2 are both closed.** Ingestion (syslog receiver,
  parsers, `POST /api/events`, the canonical `event` table from migration
  210) existed for a while with no way to read any of it back - not a
  dashboard, not an API. 7.16 closed that: `queryEvents`/`eventByRef` in
  `03-ingest/event.ts`, `GET /api/events/log[/:ref]`, and a filterable
  section in the admin dashboard. Click an actor or source IP in it and the
  list re-filters to that entity - cheap pivoting, not a separate feature.
  7.17 (`03-ingest/correlate.ts`) closed Phase 2: brute-force detection and
  LOGIN_AFTER_BRUTE_FORCE (a success right after such a streak, CRITICAL -
  the attack appears to have worked, not just been attempted), fired
  through `guard_event` via `runCorrelationPass`, called fire-and-forget
  from `ingestEvents`. Its dedupe logic shipped as a SELECT-then-INSERT and
  the first real-database run of its own test caught a genuine race -
  two correlation passes landing close together could both see "not fired
  yet" and both insert. Fixed with `INSERT ... WHERE NOT EXISTS` serialized
  by `pg_advisory_xact_lock` on `(signal, entity)`, transaction-scoped so
  it self-releases at commit.
- **MITRE ATT&CK tagging turned out to already be half-built, and
  correlate.ts had accidentally duplicated it.** `03-ingest/detect.ts` -
  built earlier in this project, the kind of thing that can fall out of
  view across a long session's own context compaction - already had a
  declarative rule table (`RULES`) where every rule carries a real ATT&CK
  technique id, wired to an on-demand `GET /api/detections`, with its own
  tests and a labelled eval corpus (`eval/detect-corpus.json`, EVAL 4). It
  had no UI and nothing ran it automatically. Meanwhile correlate.ts's
  brute-force check above was independently built this session, with no
  ATT&CK tags, covering the same "5 failures in 5 minutes" ground with its
  own separately-maintained threshold - two detectors that would have
  silently drifted apart over time. Consolidated: correlate.ts now runs
  detect.ts's `RULES`/`matchesEvent`/`runDetections` directly instead of
  hand-written counting logic, so the live/automatic/persisted path and
  the on-demand path can never disagree about what counts as a match.
  Added a fourth rule, `ssh-brute-force-by-actor` (groups by account
  instead of address - catches one account hit from many addresses, which
  the address-grouped rule alone would miss), and wired `web-probe`
  (T1595) and `root-direct-login` (T1078.003) - previously on-demand
  only - into the live path too. `guard_event.detail.attack` now carries
  the technique id on every correlation hit, surfaced in the admin
  dashboard's "Recent security events" card as a link to
  attack.mitre.org. LOGIN_AFTER_BRUTE_FORCE stays its own bespoke check
  (tagged T1078) - it is a streak-then-single shape that detect.ts's
  single/threshold taxonomy does not describe, not worth forcing in.
  Chasing this down also surfaced a real, independent bug: `src_ip::text`
  keeps a Postgres `/32` suffix on every address; `host(src_ip)` does not.
  detect.ts already used `host()`; correlate.ts's new code did not
  (fixed), and neither did the 7.16 read path in `event.ts` - the admin
  dashboard's "Ingested log events" list has been showing addresses with a
  trailing `/32` since 7.16 shipped (fixed here too).
- **`isOperatorEmail`/`requireOperator` in `05-auth/access.ts` read
  `ALLOWED_OPERATORS` fresh on every call - it is a function, not a `Set`
  computed once at module load.** That same real-database run turned every
  operator-gated route test into a 403, including files run completely
  alone. The old code built the Set once at import time; ES module imports
  evaluate before the importing file's own top-level statements do, so a
  test's `process.env.ALLOWED_OPERATORS = "..."` line - even written above
  its own imports for a human reading top to bottom - actually ran after
  `access.ts` had already read the env var empty. If you see a surprise 403
  in a test that sets this env var, this is almost certainly not that bug
  anymore, but check that the allowlist actually includes every account the
  test authenticates as - `github-remediate.integration.test.ts`'s outsider
  account was missing from it for exactly this reason and nothing caught it
  until this run.
- **Operator admin overview** (7.14, `/admin`, operator-only, in the header
  menu): budget remaining, detector health per pipeline stage over 7 days
  (ran/off/skipped/failed, per `inspection_step`/200), recent inspections,
  recent security events, circuit-breaker state. Built because there was no
  single place to check whether the pipeline was actually healthy.
- **Dependency auto-remediation PRs** (7.15): an operator can scan a
  connected GitHub repo's lockfile for known-vulnerable packages and
  generate a real pull request bumping the fix - not just a report. Built in
  direct response to graduate-program feedback: "I can upload code,
  diagnosis, but can I treat it." `06-github/client.ts` has the GitHub write
  primitives (branch, file read/write, PR); `06-github/remediate.ts` edits
  the manifest, never the lockfile (a lockfile's resolved tree needs a real
  package-manager install to stay correct); three operator-only routes
  re-check installation ownership on every call, before any GitHub
  credential is minted. **The GitHub App's Contents permission has been
  flipped to Read and write** (Mark confirmed this directly in GitHub's
  UI) - the remaining step toward an actual end-to-end PR is re-testing
  live against a real repo (`npm run github:check`), not a further code
  or settings change. PR #58 covers 7.14 and 7.15; a security review of the new
  GitHub-write surface found no high-confidence vulnerabilities (two
  candidate findings were independently verified and ruled out - see the
  PR body for both).
- The Flipper Zero integration is designed, not built: `README-INTEGRATION.md`,
  `docs/flipper-integration.md`, `docs/flipper-v05-spike.md`. It waits on a
  V0.5 hardware spike (Chromium + device over USB/BLE) before any code.
- **The model layer switches per machine, on purpose.** Local (Ollama/Hermes)
  where the hardware allows, cloud (Qwen/DeepSeek/Anthropic) otherwise - a
  `.env` change, not a code change (`AI_PROVIDER` + base URL + `MODEL_LADDER`).
  `docs/HERMES.md` is kept as the portability record: the local-model verdict
  is a property of the current hardware and is re-run when it changes, not a
  permanent no. Hardware now fully confirmed: 16 GB DDR4 (32 GB max), Celeron
  N4120 with no AVX2, 64 GB eMMC (~23 GB free). Verdict: the model fits and
  runs locally but slowly, so ladder it - local for a single audit or offline
  demo, cloud for the 100-case evaluation and batches.
- **Three live places this runs now, each with a different purpose.** The
  public Render demo (`sentinel-79z4.onrender.com`, free tier, own Postgres,
  auto-deploys from this branch) is for letting other people test it - the
  Dockerfile's `pty` stage compiles `node-pty` in a throwaway stage with a
  compiler, then discards the compiler, so the operator shell works there
  without the shipped image ever containing one; `ENABLE_CLI_EXECUTION` and
  `ENABLE_OPERATOR_SHELL` are manual `sync: false` toggles in Render's
  dashboard, off by default. Kali, run directly with `npm run dev` (not
  Docker), is where the operator shell has real tools in PATH - reached from
  the Mac over an SSH tunnel (`docs/TWO-MACHINES.md`), not a second URL to
  juggle. The Mac is where `brew`-installed tools like `chafa` get tested
  before anything built from them ships.
- The audit ledger (6.10, migration 200) records what the pipeline did, not
  only what it found.
- **Dependency hygiene:** `npm audit --audit-level=high` must stay clean -
  it's a CI gate (`Dependency audit` job). A failure here is usually
  unrelated to whatever you just changed (advisories publish on their own
  schedule, independent of this repo's commits) - confirm by checking
  whether `package.json`/`package-lock.json` are even in your diff before
  assuming you broke it, then `npm audit fix` (not `--force` unless a
  breaking bump is actually intended and verified).
