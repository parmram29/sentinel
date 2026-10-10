-- ===========================================================================
--  250  TENANT - an external GitHub identity whose audits persist
-- ===========================================================================
--
--  WHY THIS IS A NEW TABLE, NOT A DUTY ON ANALYST
--    ANALYST (020) is this system's own identity: someone who signs in with
--    an email and password and may be allowlisted as an operator. A tenant
--    is someone else's identity, borrowed from GitHub, who never has a
--    password here and must never be confused with an operator - operator
--    status is a code-level allowlist check (ALLOWED_OPERATORS), and nothing
--    about this table participates in it. Two different kinds of "who is
--    this", two different tables, so a bug that joins the wrong column fails
--    loudly instead of quietly granting the wrong privilege.
--
--  WHY KEYED ON github_user_id, NOT github_login
--    A GitHub login can be renamed by its owner or, after enough time idle,
--    reused by someone else entirely. Keying on the login would let a
--    renamed or recycled account silently inherit a stranger's audit
--    history. The numeric user id GitHub assigns at account creation never
--    changes and is never reissued - see docs/design-notes/multi-tenancy.md,
--    point 1.
--
--  WHY public_ref EXISTS ALONGSIDE tenant_id
--    Same reasoning as analyst.public_ref (020): tenant_id is a small
--    sequential integer, fast to join on but a gift to an IDOR guess if it
--    ever appears in a URL. Join on the number internally, expose the
--    unguessable uuid.
--
--  WHAT deleted_at MEANS, AND WHY THIS ISN'T JUST A HARD DELETE
--    Account deletion (built in a later phase) tries a real
--    DELETE FROM tenant first - a tenant with no spend history goes away
--    in one statement, CASCADE taking their findings with them. But a
--    tenant with real billing history hits the ON DELETE RESTRICT on
--    spend_window/spend_entry and the statement fails: that history must be
--    archived deliberately, not silently cascaded away or anonymised by
--    default (docs/design-notes/multi-tenancy.md, point 5). deleted_at is
--    set at the moment deletion is requested, before that attempt - so a
--    tenant stuck behind the RESTRICT is marked "wants to be gone" and is
--    refused new sign-ins and new audits while the operator finishes the
--    archival step, even though the row itself could not yet be removed.
--    For the common case (no billing history) the row is removed outright
--    and deleted_at is never observed.

CREATE TABLE tenant
  ( tenant_id        bigint       GENERATED ALWAYS AS IDENTITY
  , public_ref       uuid         NOT NULL DEFAULT gen_random_uuid()
  , github_user_id   bigint       NOT NULL
  , github_login     text         NOT NULL
  , created_at       timestamptz  NOT NULL DEFAULT now()
  , last_seen_at     timestamptz  NOT NULL DEFAULT now()
  , deleted_at       timestamptz
  , CONSTRAINT pk_tenant             PRIMARY KEY (tenant_id)
  , CONSTRAINT uq_tenant_public_ref  UNIQUE      (public_ref)
  , CONSTRAINT uq_tenant_github_id   UNIQUE      (github_user_id)
  , CONSTRAINT ck_tenant_seen        CHECK (last_seen_at >= created_at)
  , CONSTRAINT ck_tenant_deleted     CHECK (deleted_at IS NULL OR deleted_at >= created_at)
  );

-- "Sign in with GitHub" resolves github_user_id to a row, then updates
-- github_login and last_seen_at in case either changed since last time -
-- the lookup is always by id, the login is display-only from here on.
CREATE INDEX ix_tenant_github_login
    ON tenant (github_login);

-- Partial: sign-in and audit routes both need "is this tenant still active"
-- on the hot path, and a tombstoned tenant is the rare case, not the common
-- one.
CREATE INDEX ix_tenant_pending_deletion
    ON tenant (deleted_at)
 WHERE deleted_at IS NOT NULL;
