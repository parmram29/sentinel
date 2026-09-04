-- ===========================================================================
--  060  ACCESS_GRANT - a live login, and the record of one that ended
-- ===========================================================================
--
--  DEPTH 1. THE FIRST TABLE IN THIS SEQUENCE WITH A FOREIGN KEY.
--    It references ANALYST, so ANALYST had to be created first (020). Reverse
--    these two files and PostgreSQL stops with:
--
--      ERROR: relation "analyst" does not exist
--
--    That error is the whole reason Chapter 5 puts the ordering rule in
--    Activity 1 rather than leaving it to be discovered.
--
--  WHY IT IS NOT CALLED "session"
--    Because this schema has two things a person would call a session, and
--    they are completely different:
--
--      ACCESS_GRANT (here)  a login. Proof of who you are.
--      ENGAGEMENT   (070)   a body of audit work uploaded in several parts.
--
--    Calling both "session" guarantees that one day someone reads the wrong
--    one. Naming is the cheapest bug fix available, and it only works if it
--    is done before the second thing is built.

CREATE TABLE access_grant
  ( access_grant_id  bigint       GENERATED ALWAYS AS IDENTITY
  , token_digest     bytea        NOT NULL
  , analyst_id       bigint       NOT NULL
  , issued_at        timestamptz  NOT NULL DEFAULT now()
  , expires_at       timestamptz  NOT NULL
  , withdrawn_at     timestamptz
  , issued_to        inet
  , issued_for       text
  , CONSTRAINT pk_access_grant          PRIMARY KEY (access_grant_id)
  , CONSTRAINT uq_access_grant_digest   UNIQUE      (token_digest)
  , CONSTRAINT fk_access_grant_analyst  FOREIGN KEY (analyst_id)
                                        REFERENCES analyst (analyst_id)
                                        ON DELETE CASCADE
  , CONSTRAINT ck_access_grant_lifespan CHECK (expires_at > issued_at)
  );

-- THE MOST IMPORTANT COLUMN HERE IS token_digest, NOT token
--   The token itself is never stored. Only a digest of it.
--
--   If this table held live tokens and the database leaked, the attacker
--   would not need to crack a single password. They would paste the tokens
--   into a browser and be signed in as every user immediately. Storing only
--   the digest means a leaked copy of this table contains nothing usable.
--
--   AND NOTE THE DIGEST IS NOT argon2
--     analyst.secret_digest uses argon2id, which is deliberately slow.
--     This column uses SHA-256, which is fast. That is not an inconsistency.
--
--     argon2 exists to defend a GUESSABLE secret. A password might be a
--     dictionary word, and slowness is what makes a billion guesses
--     impractical.
--
--     A session token is 32 random bytes. Nobody is guessing it, ever. Making
--     the check slow would buy no security and would add that cost to every
--     single authenticated request.
--
--     Match the defence to the actual threat, not to a habit.

-- WHY withdrawn_at INSTEAD OF DELETING THE ROW
--   Chapter 5 notes that DELETE removes rows while leaving the table
--   structure in place - and that it does not ask whether you meant it.
--   Here the answer is not to delete at all. Signing out sets withdrawn_at.
--
--   The row survives, so the question "was this login active when that
--   suspicious event was recorded" can still be answered. A security tool
--   that cannot answer that about itself is not much of a security tool.

-- WHY ON DELETE CASCADE, WHEN 090 USES SET NULL FOR THE SAME PARENT
--   A grant pointing at a deleted analyst is a working credential for an
--   account that no longer exists. It has no value and considerable danger,
--   so it goes when the analyst goes.
--
--   Chapter 5 presents the two clauses as syntax. Which one to choose is the
--   design question, and the answer differs per table even for the same
--   parent: delete the credentials, keep the audit trail.

CREATE INDEX ix_access_grant_analyst
    ON access_grant (analyst_id);

-- "Show me everywhere I am signed in", and the revoke-all-sessions action.

CREATE INDEX ix_access_grant_expiry
    ON access_grant (expires_at)
 WHERE withdrawn_at IS NULL;

-- Partial: the cleanup job only cares about grants that are still live.
-- A grant already withdrawn needs no expiry sweep.
