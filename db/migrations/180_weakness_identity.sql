-- ===========================================================================
--  180  WEAKNESS_IDENTITY - the same problem, recognised across inspections
-- ===========================================================================
--
--  A NOTE ON THE NUMBER, BECAUSE THE RULE CHANGED
--    Migrations 020 to 110 are ordered by FOREIGN KEY DEPTH: the table that
--    is referenced is created before the table that references it, which is
--    the rule from Chapter 5.
--
--    From 140 onward the ordering is CHRONOLOGICAL instead, and that is not
--    a lapse. Depth ordering answers "in what order must these be created
--    from nothing". Once a schema is deployed, that question is settled - the
--    earlier files have already run and cannot be reordered. The only
--    question left is "what happened next", and the answer is time.
--
--    This table would be depth 0 in a fresh build, since it references
--    nothing. It is numbered 180 because it was written after 170.
--
--  THE PROBLEM IT SOLVES
--    Audit a file. Get five findings. Fix nothing. Audit it again.
--
--    Today that produces five MORE weakness rows, indistinguishable from the
--    first five. The history is a pile of duplicates, "how many open issues
--    are there" has no answer, and nothing can ever be marked as fixed or as
--    a false positive - because there is no "it", only a series of unrelated
--    sightings.
--
--    Every real scanner solves this the same way: give the finding a stable
--    identity derived from what it IS, not from when it was seen.
--
--  WHY A SEPARATE TABLE RATHER THAN COLUMNS ON WEAKNESS
--    Because the lifetime is different, and that is what tables are for.
--
--      weakness           one SIGHTING. Belongs to one inspection. Immutable
--                         - it records what was observed on that run and is
--                         never edited afterwards.
--
--      weakness_identity  one ISSUE, across every inspection that saw it.
--                         Mutable: it is triaged, confirmed, dismissed,
--                         reopened.
--
--    Putting the state on weakness would mean editing history to record a
--    decision made later, and would raise the question of WHICH of the five
--    duplicate rows holds the truth. Splitting them means an inspection's
--    record stays exactly what that inspection found, and the human judgement
--    lives in one row that all of them point at.
--
--    This is the same reasoning as the ledger in 110: append the observations,
--    keep the running state separately, never rewrite what happened.

CREATE TABLE weakness_identity
  ( weakness_identity_id  bigint       GENERATED ALWAYS AS IDENTITY
  , fingerprint           bytea        NOT NULL
  , category              text         NOT NULL
  , gravity               text         NOT NULL
  , gravity_order         smallint     NOT NULL
  , source_label          text
  , triage                text         NOT NULL DEFAULT 'open'
  , triage_note           text
  , triaged_by            bigint
  , triaged_at            timestamptz
  , first_seen_at         timestamptz  NOT NULL DEFAULT now()
  , last_seen_at          timestamptz  NOT NULL DEFAULT now()
  , sightings             integer      NOT NULL DEFAULT 1
  , CONSTRAINT pk_weakness_identity      PRIMARY KEY (weakness_identity_id)

  -- THE CONSTRAINT THE WHOLE TABLE EXISTS FOR.
  --   One row per distinct problem. A second sighting of the same
  --   fingerprint cannot insert a second row - it has to find this one and
  --   update it. The uniqueness is enforced here rather than in application
  --   code, so two concurrent audits of the same file cannot both decide
  --   they are the first to see it.
  , CONSTRAINT uq_weakness_identity_fp   UNIQUE      (fingerprint)

  , CONSTRAINT fk_weakness_identity_who  FOREIGN KEY (triaged_by)
                                         REFERENCES analyst (analyst_id)
                                         ON DELETE SET NULL

  -- 'open'            seen, nobody has looked at it yet
  -- 'confirmed'       a human agreed it is real
  -- 'false_positive'  a human disagreed. Never report it again.
  -- 'accepted'        real, understood, deliberately not being fixed
  -- 'fixed'           no longer present in the code
  , CONSTRAINT ck_weakness_identity_triage CHECK
      (triage IN ('open', 'confirmed', 'false_positive', 'accepted', 'fixed'))

  -- A decision needs a decider. Anything a person chose must record who and
  -- when; anything still 'open' has had no decision, so it must not claim
  -- one. Without this, rows drift into "somebody dismissed this, we have no
  -- idea who" - which is exactly the audit trail a security tool cannot
  -- afford to lose.
  , CONSTRAINT ck_weakness_identity_triage_meta CHECK
      ( ( triage = 'open'  AND triaged_at IS NULL )
     OR ( triage <> 'open' AND triaged_at IS NOT NULL ) )

  , CONSTRAINT ck_weakness_identity_seen  CHECK (last_seen_at >= first_seen_at)
  , CONSTRAINT ck_weakness_identity_count CHECK (sightings > 0)
  , CONSTRAINT ck_weakness_identity_order CHECK
      ( ( gravity = 'CRITICAL' AND gravity_order = 0 )
     OR ( gravity = 'HIGH'     AND gravity_order = 1 )
     OR ( gravity = 'MEDIUM'   AND gravity_order = 2 )
     OR ( gravity = 'LOW'      AND gravity_order = 3 )
     OR ( gravity = 'INFO'     AND gravity_order = 4 ) )
  );

-- The triage queue: what is open, worst first, oldest first within a level.
-- Partial, because a closed finding is not what anybody opens this screen to
-- see, and excluding them keeps the index small no matter how much history
-- accumulates.
CREATE INDEX ix_weakness_identity_open
    ON weakness_identity (gravity_order, first_seen_at)
 WHERE triage IN ('open', 'confirmed');


-- ===========================================================================
--  Linking a sighting to its identity
-- ===========================================================================

ALTER TABLE weakness
  ADD COLUMN weakness_identity_id bigint,
  ADD COLUMN line_start           integer,
  ADD COLUMN line_end             integer,
  ADD COLUMN detector             text NOT NULL DEFAULT 'model',
  ADD COLUMN confidence           text NOT NULL DEFAULT 'probable';

-- NULLABLE, and that is deliberate.
--   Every weakness row that already exists predates fingerprinting. Making
--   this NOT NULL would mean inventing an identity for rows whose input is
--   gone, and a fabricated fingerprint is worse than an absent one: it would
--   merge unrelated findings or split identical ones, silently, for ever.
--
--   New rows always set it. Old rows honestly say "unknown".
ALTER TABLE weakness
  ADD CONSTRAINT fk_weakness_identity
      FOREIGN KEY (weakness_identity_id)
      REFERENCES weakness_identity (weakness_identity_id)
      ON DELETE SET NULL;

-- WHO FOUND IT. The column that makes the difference between "an AI said so"
-- and "a scanner matched a known issuer prefix".
--
--   'model'      the language model read the code and formed an opinion
--   'secret'     a deterministic pattern or entropy match
--   'dependency' a lockfile entry matched a published advisory
ALTER TABLE weakness
  ADD CONSTRAINT ck_weakness_detector
      CHECK (detector IN ('model', 'secret', 'dependency'));

-- HOW SURE. Not decoration - it changes what the interface is entitled to
-- claim and what a CI gate is entitled to fail a build over.
--
--   'certain'   mechanically verifiable. An AWS key prefix is an AWS key
--               prefix; a lockfile version either is or is not in the
--               affected range. No judgement was involved.
--   'probable'  a considered opinion that could be wrong.
--
-- Every finding the model produces is 'probable', including the ones it is
-- most confident about, because the model's confidence in itself is not
-- evidence. Only mechanical checks earn 'certain'.
ALTER TABLE weakness
  ADD CONSTRAINT ck_weakness_confidence
      CHECK (confidence IN ('certain', 'probable'));

-- A line range must be a range. line_end before line_start is a bug in
-- whatever wrote it, and the database is a cheaper place to find that than a
-- rendered report with a nonsensical citation in it.
ALTER TABLE weakness
  ADD CONSTRAINT ck_weakness_lines
      CHECK ( (line_start IS NULL AND line_end IS NULL)
           OR (line_start >= 1 AND line_end >= line_start) );

CREATE INDEX ix_weakness_by_identity
    ON weakness (weakness_identity_id)
 WHERE weakness_identity_id IS NOT NULL;

-- "Show me every time this exact problem has been seen, newest first."


-- ===========================================================================
--  The triage view
-- ===========================================================================
--
--  WITHHOLDS offending_code, for the same reason weakness_digest does in 120:
--  a screen that lists and counts problems does not need the vulnerable
--  source, and a view that cannot select a column cannot leak it.

CREATE VIEW triage_queue AS
SELECT wi.weakness_identity_id
     , wi.fingerprint
     , wi.category
     , wi.gravity
     , wi.gravity_order
     , wi.source_label
     , wi.triage
     , wi.first_seen_at
     , wi.last_seen_at
     , wi.sightings
     , w.summary
     , w.remedy
     , w.line_start
     , w.line_end
     , w.detector
     , w.confidence
  FROM weakness_identity wi

  -- The MOST RECENT sighting, not an arbitrary one.
  --   A plain join to weakness would produce one row per sighting, and the
  --   queue would show the same issue four times because it has been seen
  --   four times. LATERAL with LIMIT 1 picks exactly one - the newest - so
  --   the wording shown is the wording from the latest run rather than
  --   whatever the first run happened to say.
  --
  --   This is the same fan-out that made the engagement report overstate
  --   cost: one parent, many children, and a join that multiplies instead of
  --   choosing.
  LEFT JOIN LATERAL (
       SELECT summary, remedy, line_start, line_end, detector, confidence
         FROM weakness
        WHERE weakness.weakness_identity_id = wi.weakness_identity_id
        ORDER BY weakness_id DESC
        LIMIT 1
  ) w ON true;

-- NOT UPDATABLE, and Chapter 5 says why: a view over a join is not a view
-- PostgreSQL can write through, because a single UPDATE could not know which
-- underlying table to change. Triage decisions are written to
-- weakness_identity directly.
