-- ===========================================================================
--  140  SERVICE_TOKEN - credentials for machines, not people
-- ===========================================================================
--
--  DEPTH 1. References ANALYST (020), so it comes after it. Same rule as
--  everything else in this sequence.
--
--  WHY THIS IS A NEW FILE AND NOT AN EDIT TO 060
--    ACCESS_GRANT could almost hold these. It does not, for two reasons - one
--    procedural, one architectural.
--
--    Procedurally: migrations are forward-only. 060 has already been applied
--    on a real database, so it is finished. New work is a new file, and the
--    numbering leaves room for exactly this.
--
--    Architecturally: a login and an API token are different things wearing
--    similar clothes.
--
--      ACCESS_GRANT   a person, in a browser, for hours. Dies on sign-out.
--      SERVICE_TOKEN  a program, with no browser, for months. Dies when
--                     revoked, and carries SCOPES limiting what it may do.
--
--    Storing both in one table would mean every query about one has to
--    remember to exclude the other, and eventually one of them would not.
--
--  WHY SCOPES EXIST AT ALL
--    A session belongs to a person and carries everything that person may do.
--    A token belongs to a program that should do exactly one job. A token
--    issued so an assistant can audit code has no business reading the
--    security event log, and saying so in the token is the only way to
--    guarantee it.
--
--    This is least privilege, and a token is where it is cheapest to apply.

CREATE TABLE service_token
  ( service_token_id  bigint       GENERATED ALWAYS AS IDENTITY
  , token_digest      bytea        NOT NULL
  , token_prefix      text         NOT NULL
  , analyst_id        bigint       NOT NULL
  , label             text         NOT NULL
  , scopes            text[]       NOT NULL
  , issued_at         timestamptz  NOT NULL DEFAULT now()
  , expires_at        timestamptz
  , revoked_at        timestamptz
  , last_used_at      timestamptz
  , CONSTRAINT pk_service_token         PRIMARY KEY (service_token_id)
  , CONSTRAINT uq_service_token_digest  UNIQUE      (token_digest)
  , CONSTRAINT fk_service_token_analyst FOREIGN KEY (analyst_id)
                                        REFERENCES analyst (analyst_id)
                                        ON DELETE CASCADE
  , CONSTRAINT ck_service_token_scopes  CHECK
      ( cardinality(scopes) > 0
        AND scopes <@ ARRAY['audit:run', 'audit:read', 'scan:url']::text[] )
  , CONSTRAINT ck_service_token_expiry  CHECK (expires_at IS NULL OR expires_at > issued_at)
  , CONSTRAINT ck_service_token_prefix  CHECK (token_prefix ~ '^snt_[A-Za-z0-9_-]{8}$')
  );

-- ck_service_token_scopes - THE MOST IMPORTANT LINE IN THIS FILE
--   `scopes <@ ARRAY[...]` reads "scopes is contained by this set". It makes
--   an unrecognised scope IMPOSSIBLE TO STORE.
--
--   Note what is NOT in that list: anything reaching /api/execute. Command
--   execution has been operator-only, behind a real human login, for the life
--   of this project, and a token is exactly the credential that would quietly
--   erode that - a program deciding on its own to run a shell command is the
--   whole failure mode.
--
--   Writing the allowed set into a CHECK rather than into application code
--   means widening it is a migration: a reviewed, checksummed, deliberate act
--   with a name on it. That is the correct amount of friction for the line
--   between "read my findings" and "run commands on my server".
--
--   cardinality(scopes) > 0 closes the other door. An empty array is not "no
--   permissions" to a naive check - `every(scope in scopes)` over an empty
--   list is vacuously true in most languages, so a scopeless token could pass
--   a check that a scoped one fails. Refusing to store one removes the
--   question.

-- WHY token_digest AND NOT token
--   Same reasoning as ACCESS_GRANT (060), and it matters more here. A leaked
--   session token expires in hours. A leaked API token may be valid for
--   months and is used by an unattended program, so nobody is watching when
--   it starts being used by somebody else.
--
--   SHA-256, not argon2. The token is 32 random bytes - unguessable - so
--   slowness would buy nothing and would tax every single API call. Match the
--   defence to the threat, not to a habit.

-- WHY token_prefix IS STORED IN THE CLEAR
--   The full token is shown once and never again. Without something readable,
--   a person with four tokens has no way to tell which one to revoke, and
--   revokes all four to be safe - or, worse, revokes none.
--
--   The prefix is the first 8 characters after `snt_`: enough to recognise a
--   token you are holding, useless to anyone who only has this table. This is
--   the pattern GitHub and Stripe use, for exactly this reason.
--
--   The `snt_` prefix is also what lets secret scanners recognise one of
--   these in a pushed commit. A credential that announces what it is gets
--   caught; an anonymous blob of base64 does not.

-- WHY revoked_at RATHER THAN DELETE
--   "This token was used to run that audit last Tuesday" must stay
--   answerable after the token is turned off. Deleting the row deletes the
--   answer.

CREATE INDEX ix_service_token_analyst
    ON service_token (analyst_id);

-- "Show me my tokens", and the revoke-all action.

CREATE INDEX ix_service_token_live
    ON service_token (expires_at)
 WHERE revoked_at IS NULL;

-- Partial: the expiry sweep only cares about tokens still live. A revoked
-- token needs no further attention.
