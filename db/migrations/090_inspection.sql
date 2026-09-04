-- ===========================================================================
--  090  INSPECTION - one run of the auditor over one payload
-- ===========================================================================
--
--  DEPTH 2. THE DEEPEST POINT SO FAR.
--    It references ENGAGEMENT (070) and ANALYST (020). ENGAGEMENT itself
--    references ANALYST. So the chain is three deep:
--
--        analyst  ->  engagement  ->  inspection
--
--    and the files run in exactly that order. This is the point where the
--    Chapter 5 ordering rule stops being a formality: two levels of
--    indirection is where a hand-ordered script normally goes wrong.
--
--  WHY "inspection" AND NOT "audit"
--    "audit" is overloaded to uselessness - it means the security review, the
--    financial review, and the change log, often in the same codebase. An
--    inspection is one run of the tool over one payload, which is what a row
--    here actually is.
--
--  WHY THE SUBMITTED CODE IS NOT STORED
--    Only content_digest, a SHA-256 of the payload. The source itself is
--    never written to this database.
--
--    The reason is worth stating: people submit their private code to a
--    security tool. Every byte kept is a byte that can leak. A digest is
--    enough to answer "have I seen this exact content before", which is the
--    only question the system needs to ask of it.
--
--  AND THAT DIGEST IS THE CACHE
--    Same content plus same model equals an answer already computed. Cost
--    stops scaling with the number of audits and starts scaling with the
--    number of DISTINCT payloads, which during development is a far smaller
--    number - the same files get re-run constantly.
--
--    Naming a thing by the hash of its contents is how Git names commits and
--    how Docker names layers. It is a borrowed technique, not a homemade one.

CREATE TABLE inspection
  ( inspection_id     bigint         GENERATED ALWAYS AS IDENTITY
  , public_ref        uuid           NOT NULL DEFAULT gen_random_uuid()
  , engagement_id     bigint
  , analyst_id        bigint
  , content_digest    bytea          NOT NULL
  , content_bytes     integer        NOT NULL
  , source_label      text
  , provider          text           NOT NULL
  , model_name        text           NOT NULL
  , reply_route       text
  , run_state         text           NOT NULL DEFAULT 'queued'
  , failure_code      text
  , verdict           text
  , clean_result      boolean
  , tokens_sent       integer
  , tokens_returned   integer
  , cost_usd          numeric(12,6)
  , started_at        timestamptz    NOT NULL DEFAULT now()
  , finished_at       timestamptz
  , CONSTRAINT pk_inspection             PRIMARY KEY (inspection_id)
  , CONSTRAINT uq_inspection_ref         UNIQUE      (public_ref)
  , CONSTRAINT fk_inspection_engagement  FOREIGN KEY (engagement_id)
                                         REFERENCES engagement (engagement_id)
                                         ON DELETE SET NULL
  , CONSTRAINT fk_inspection_analyst     FOREIGN KEY (analyst_id)
                                         REFERENCES analyst (analyst_id)
                                         ON DELETE SET NULL
  , CONSTRAINT ck_inspection_provider    CHECK (provider IN ('qwen', 'anthropic'))
  , CONSTRAINT ck_inspection_route       CHECK (reply_route IS NULL OR reply_route IN ('tool', 'json'))
  , CONSTRAINT ck_inspection_state       CHECK (run_state IN ('queued', 'running', 'succeeded', 'failed', 'served_from_cache'))
  , CONSTRAINT ck_inspection_bytes       CHECK (content_bytes > 0)
  , CONSTRAINT ck_inspection_cost        CHECK (cost_usd IS NULL OR cost_usd >= 0)
  , CONSTRAINT ck_inspection_finish      CHECK (finished_at IS NULL OR finished_at >= started_at)
  , CONSTRAINT ck_inspection_settled     CHECK
      ( run_state IN ('queued', 'running')
        OR finished_at IS NOT NULL )
  );

-- ck_inspection_settled IS THE ONE WORTH READING TWICE
--   It says: an inspection that is no longer queued or running MUST have a
--   finish time. Without it, a crash between "mark succeeded" and "record the
--   finish time" leaves a row that claims to be complete and has no end -
--   and every duration report quietly skips it or divides by null forever.
--
--   Chapter 5 introduces CHECK as a way to constrain a single column's
--   values. Used across columns like this, it stops a row from being
--   internally contradictory, which is a class of bug that is otherwise found
--   only by noticing that a number looks wrong months later.

-- WHY run_state EXISTS AT ALL
--   Today an inspection either returns or throws, so its state is whatever
--   the caller happens to be holding. Once inspections become queued jobs
--   they have a lifecycle, and a lifecycle that is not written down cannot be
--   observed. failure_code gives the classification that
--   src/server/06-ai/errors.ts already computes a permanent home, which turns
--   "the provider seems flaky lately" into a query.

CREATE INDEX ix_inspection_analyst_recent
    ON inspection (analyst_id, started_at DESC);

-- The history screen: this analyst's inspections, newest first.

CREATE INDEX ix_inspection_engagement
    ON inspection (engagement_id);

-- Everything belonging to one engagement, for the continuing report.

CREATE UNIQUE INDEX ux_inspection_cache
    ON inspection (content_digest, model_name)
 WHERE run_state = 'succeeded';

-- THIS IS THE CACHE, AND NOTE WHAT IT IS NOT
--   It is a partial UNIQUE INDEX, not a named table CONSTRAINT, because
--   PostgreSQL has no partial unique CONSTRAINT - only a partial unique
--   INDEX. Everything else in this schema is a named constraint as Chapter 5
--   advises; this one cannot be, and the reason is a limitation of the engine
--   rather than a lapse in style. Worth knowing before someone "fixes" it.
--
--   The WHERE clause is what makes it correct: a failed inspection must never
--   be served as a cached answer, and two failures of the same payload must
--   both be allowed to exist. Only successes are unique, and only successes
--   are cacheable. The database enforces that; the application does not have
--   to remember it.
