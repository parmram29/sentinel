-- ===========================================================================
--  260  TENANT SCOPING - the same code, two owners, two identities
-- ===========================================================================
--
--  THE BUG THIS CLOSES
--    weakness_identity.fingerprint (180) is derived from category, source
--    path and normalised code - nothing about who submitted it. Two
--    unrelated tenants with the identical vulnerable line
--    (db.query("SELECT * FROM users WHERE id=" + id) in src/db.js, say)
--    produce the SAME fingerprint. If tenant A dismisses it as a false
--    positive, tenant B's unrelated audit of their own different codebase
--    silently inherits that dismissal and is told "clean" - not a wrong
--    answer, a reassuring one. See docs/design-notes/multi-tenancy.md and
--    the RESUME(multi-tenant-identity) note this migration closes, in
--    src/server/02-data/fingerprint.ts.
--
--    This is not hypothetical even for today's single-tenant deployment:
--    auditRoute writes an inspection row whenever a database is configured,
--    PUBLIC_DEMO or not - so two unrelated strangers using the public demo
--    already collide on this before any tenant code exists. tenant_id NULL
--    is "no tenant" (self-hosted, or today's public demo), and the fix
--    below closes the collision for that case too, for free.
--
--  WHY tenant_id IS NULLABLE
--    Self-hosted operation, and anything audited before this migration, has
--    no tenant at all. NULL means exactly that - not "tenant zero", an
--    absence. NULLS NOT DISTINCT on the indexes below makes that absence
--    behave the way the single global identity already did: one NULL-tenant
--    fingerprint, like one fingerprint today.
--
--  WHY THE NEW INDEX IS CREATED BEFORE THE OLD CONSTRAINT IS DROPPED
--    Reverse the order and there is a window, between the DROP and the
--    CREATE, where nothing enforces fingerprint uniqueness at all - two
--    concurrent audits could both insert the same (tenant_id, fingerprint)
--    pair, exactly the race uq_weakness_identity_fp exists to prevent in
--    180. Creating the replacement first means the old constraint is only
--    ever dropped once something equally strong already stands in for it.
--
--  WHY CASCADE HERE, WHEN 090 AND 180 USE SET NULL FOR analyst_id
--    analyst_id/triaged_by point at SENTINEL'S OWN staff; deleting an
--    analyst must not destroy the audit history they happened to touch -
--    the work outlives the employee. tenant_id points at the person the
--    work is ABOUT. Deleting a tenant's account is a request to remove
--    their vulnerable code and findings, not to anonymise an unrelated
--    record - so their inspections and identities go with them. Financial
--    history is the deliberate exception: see 270.

ALTER TABLE weakness_identity
  ADD COLUMN tenant_id bigint;

ALTER TABLE inspection
  ADD COLUMN tenant_id bigint;

ALTER TABLE weakness_identity
  ADD CONSTRAINT fk_weakness_identity_tenant
      FOREIGN KEY (tenant_id)
      REFERENCES tenant (tenant_id)
      ON DELETE CASCADE;

ALTER TABLE inspection
  ADD CONSTRAINT fk_inspection_tenant
      FOREIGN KEY (tenant_id)
      REFERENCES tenant (tenant_id)
      ON DELETE CASCADE;

-- THE REPLACEMENT, CREATED FIRST.
--   (tenant_id, fingerprint) rather than (fingerprint) alone: two tenants
--   may now legitimately share a fingerprint, and NULLS NOT DISTINCT keeps
--   today's single-NULL-tenant behaviour exactly as it was - one row per
--   fingerprint when there is no tenant, same as before this migration.
CREATE UNIQUE INDEX uq_weakness_identity_fp_tenant
    ON weakness_identity (tenant_id, fingerprint) NULLS NOT DISTINCT;

-- THE ORIGINAL, DROPPED SECOND, NOW THAT ITS REPLACEMENT IS LIVE.
ALTER TABLE weakness_identity
  DROP CONSTRAINT uq_weakness_identity_fp;

CREATE INDEX ix_weakness_identity_tenant
    ON weakness_identity (tenant_id)
 WHERE tenant_id IS NOT NULL;

CREATE INDEX ix_inspection_tenant
    ON inspection (tenant_id)
 WHERE tenant_id IS NOT NULL;

-- "Show me this tenant's history" / "show me this tenant's open findings" -
-- both partial, for the same reason as every other tenant_id index here:
-- most rows today have no tenant, and a plain index would spend most of
-- its size pointing at rows no tenant-scoped query ever asks for.
