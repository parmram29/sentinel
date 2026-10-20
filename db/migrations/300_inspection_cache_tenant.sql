-- ===========================================================================
--  300  TENANT-SCOPE THE INSPECTION CACHE - the same gap, a different index
-- ===========================================================================
--
--  THE BUG THIS CLOSES
--    ux_inspection_cache (090) is a partial UNIQUE INDEX on
--    (content_digest, model_name) WHERE run_state = 'succeeded' - the cache
--    that lets an identical payload skip paying the provider twice. 260 gave
--    weakness_identity and inspection a tenant_id column and fixed the
--    FINDING-identity collision between tenants, but this separate index on
--    the same table was never touched - the identical class of bug 260's
--    own header describes, missed in a different place.
--
--    Two different tenants auditing byte-identical content against the same
--    model collide on this index. cachedInspection()'s SELECT is already
--    tenant-scoped (phase 5), so the second tenant's check correctly finds
--    nothing, the real provider gets called and paid for - and then
--    recordInspection()'s INSERT hits this constraint and the whole request
--    fails outright. Not a wrong answer, a 500, for exactly the "two
--    tenants with the same code" case multi-tenancy exists to support.
--    Found by two tenants' test fixtures auditing identical payloads
--    against a real database for the first time, not by schema review.
--
--  WHY NULLS NOT DISTINCT, WHY CREATE-BEFORE-DROP
--    Same reasoning as 260: a NULL tenant (self-hosted, or anything audited
--    before this migration) keeps one shared cache slot per (content,
--    model), exactly today's behaviour, and the replacement index exists
--    before the original is dropped so there is never a window with no
--    uniqueness guarantee on the cache at all.
--
--  WHY THE NEW NAME, NOT A REUSED ux_inspection_cache
--    Same convention 260 already set for uq_weakness_identity_fp ->
--    uq_weakness_identity_fp_tenant: the name says what the index actually
--    covers now. inspection.integration.test.ts's own assertion on the
--    constraint-violation error message updates to match.

CREATE UNIQUE INDEX ux_inspection_cache_tenant
    ON inspection (content_digest, model_name, tenant_id) NULLS NOT DISTINCT
 WHERE run_state = 'succeeded';

DROP INDEX ux_inspection_cache;
