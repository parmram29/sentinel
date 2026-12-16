-- ===========================================================================
--  280  TENANT_ACCESS_GRANT - a tenant's live login, kept apart from staff
-- ===========================================================================
--
--  WHY A SEPARATE TABLE RATHER THAN A tenant_id COLUMN ON access_grant
--    access_grant (060) is proof of who an ANALYST is - Sentinel's own
--    staff, allowlisted as operators by email. A tenant is someone else's
--    identity, borrowed from GitHub, with no password here and no duty
--    column, ever. Sharing one table would mean either a nullable
--    analyst_id/tenant_id pair (which of the two is set becomes the only
--    thing distinguishing a staff session from a visitor's) or a CHECK
--    doing the work a second table does for free. A bug that resolves the
--    wrong column on a shared table grants the wrong privilege; a bug
--    that resolves the wrong TABLE fails to find a row at all. The second
--    failure mode is the one worth having.
--
--  WHY THE COLUMNS MATCH access_grant'S CURRENT NAMES, NOT ITS ORIGINAL ONES
--    060 originally called this column withdrawn_at; 150 renamed it to
--    revoked_at once a second table (service_token) needed the same
--    concept under a different name and the mismatch became a real bug
--    (see 150's own header). This table is created fresh, after that
--    lesson was already learned, so it starts with revoked_at rather than
--    repeating the rename.
--
--  WHY ON DELETE CASCADE, THE SAME CHOICE access_grant MAKES
--    A grant pointing at a deleted tenant is a working credential for an
--    account that no longer exists - no value, real danger. This is the
--    opposite choice from 270's spend_window (RESTRICT, because that is
--    financial history, not a credential): what the row IS decides the
--    clause, not which parent table it happens to point at.

CREATE TABLE tenant_access_grant
  ( tenant_access_grant_id  bigint       GENERATED ALWAYS AS IDENTITY
  , token_digest            bytea        NOT NULL
  , tenant_id               bigint       NOT NULL
  , issued_at               timestamptz  NOT NULL DEFAULT now()
  , expires_at              timestamptz  NOT NULL
  , revoked_at              timestamptz
  , issued_to               inet
  , issued_for              text
  , CONSTRAINT pk_tenant_access_grant          PRIMARY KEY (tenant_access_grant_id)
  , CONSTRAINT uq_tenant_access_grant_digest   UNIQUE      (token_digest)
  , CONSTRAINT fk_tenant_access_grant_tenant   FOREIGN KEY (tenant_id)
                                               REFERENCES tenant (tenant_id)
                                               ON DELETE CASCADE
  , CONSTRAINT ck_tenant_access_grant_lifespan CHECK (expires_at > issued_at)
  );

CREATE INDEX ix_tenant_access_grant_tenant
    ON tenant_access_grant (tenant_id);

-- "Show me everywhere this tenant is signed in", and a future
-- revoke-all-sessions action, same as access_grant's equivalent index.

CREATE INDEX ix_tenant_access_grant_expiry
    ON tenant_access_grant (expires_at)
 WHERE revoked_at IS NULL;

-- Partial, same reasoning as access_grant: the cleanup sweep only cares
-- about grants that are still live.
