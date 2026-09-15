-- ===========================================================================
--  200  INSPECTION_STEP - how a report was produced, not just what it said
-- ===========================================================================
--
--  WHAT WAS MISSING
--    inspection (090) records the OUTCOME of an audit thoroughly: which
--    model, which request shape, how many tokens, what it cost, whether it
--    came from cache. weakness (100) records the findings.
--
--    Neither records the PROCESS. Four detectors can contribute to a report
--    and the stored result cannot say which of them ran. A report with no
--    dependency findings is indistinguishable from a report where the
--    dependency scan was switched off, and both look like a clean lockfile.
--
--    That is the same failure the host audit named in 3.17: a check that did
--    not run must never look like a check that passed. This table applies
--    that rule to the audit pipeline itself.
--
--  WHAT IT ANSWERS
--    Six months later, about a stored report:
--      - which detectors ran, and which were off, and why
--      - how many findings each produced BEFORE merging
--      - which rule pack version was in force
--      - whether the model took the forced-schema path or the fallback
--      - where the time went
--
--    None of that is recoverable afterwards. Either it is written down when
--    it happens or it is gone.
--
--  A TABLE RATHER THAN A jsonb COLUMN ON inspection
--    A column would have been fewer lines. A table makes the interesting
--    questions QUERIES rather than scans: how often is the dependency scan
--    skipped, how long does the secret scanner take on large payloads, how
--    many audits fell back to JSON mode this week. Those are the questions
--    that make the ledger worth keeping, and a jsonb blob answers none of
--    them without unnesting every row.
--
--  ON DELETION
--    CASCADE, and the reasoning is 080's: a step is meaningless without the
--    inspection it belongs to. This is the opposite of guard_event, which is
--    anonymised and kept, because a security log must outlive the account it
--    describes. A step is not evidence about a person.
--
--  EDIT THIS FILE WHEN
--    - a new detector or pipeline stage exists (widen ck_step_stage, and
--      read the note on that constraint first)

CREATE TABLE inspection_step
  ( step_id         bigint       GENERATED ALWAYS AS IDENTITY
  , inspection_id   bigint       NOT NULL
  , step_no         smallint     NOT NULL
  , stage           text         NOT NULL
  , outcome         text         NOT NULL
  , reason          text
  , findings_count  integer      NOT NULL DEFAULT 0
  , elapsed_ms      integer
  , detail          jsonb        NOT NULL DEFAULT '{}'::jsonb
  , CONSTRAINT pk_inspection_step        PRIMARY KEY (step_id)
  , CONSTRAINT uq_inspection_step_order  UNIQUE      (inspection_id, step_no)
  , CONSTRAINT fk_inspection_step_parent FOREIGN KEY (inspection_id)
                                         REFERENCES inspection (inspection_id)
                                         ON DELETE CASCADE

  -- WHICH PART OF THE PIPELINE THIS WAS.
  --
  --   THE LIST INCLUDES STAGES THAT DO NOT EXIST YET, DELIBERATELY, AND
  --   MIGRATION 180 IS WHY. ck_weakness_detector was written as
  --   ('model', 'secret', 'dependency') at a moment when those were the only
  --   detectors. Two more have been built since, and every attempt to store
  --   one of their findings would have violated a constraint written before
  --   they existed - a bug that had been waiting in the schema for months
  --   because nothing had tried to insert the row yet.
  --
  --   So this names what is planned as well as what is running. 'scanner'
  --   and 'host' have no writer today; when phases 9 and 10 land they will
  --   not need a migration to be allowed to speak.
  , CONSTRAINT ck_step_stage
      CHECK (stage IN ( 'rules'       -- which rule pack was selected
                      , 'model'       -- the language model call
                      , 'secret'      -- deterministic credential scan
                      , 'dependency'  -- lockfile against advisories
                      , 'scanner'     -- nmap / nikto (phase 10)
                      , 'host'        -- this machine's own posture (phase 9)
                      , 'merge'       -- deduplication across detectors
                      ))

  -- WHAT HAPPENED, AND 'off' IS NOT 'ran AND FOUND NOTHING'.
  --
  --   This distinction is the entire reason the table exists.
  --
  --     ran      it executed and produced findings_count results
  --     off      a setting disables it; reason names the setting
  --     skipped  it did not apply here, e.g. no lockfile in this payload
  --     failed   it tried and errored; reason carries the message
  --
  --   Collapsing 'off' and 'skipped' into "no findings" is how a report
  --   comes to look clean because nobody looked.
  , CONSTRAINT ck_step_outcome
      CHECK (outcome IN ('ran', 'off', 'skipped', 'failed'))

  , CONSTRAINT ck_step_counts
      CHECK (findings_count >= 0 AND (elapsed_ms IS NULL OR elapsed_ms >= 0))

  -- A step that did not simply run owes an explanation. Without this, 'off'
  -- with a NULL reason is only marginally better than no row at all.
  , CONSTRAINT ck_step_reason_present
      CHECK (outcome = 'ran' OR reason IS NOT NULL)
  );

-- The ledger is always read for one inspection, in order.
CREATE INDEX ix_inspection_step_parent
    ON inspection_step (inspection_id, step_no);

-- "How often was the dependency scan off last month" is the question this
-- table exists to answer cheaply.
CREATE INDEX ix_inspection_step_stage
    ON inspection_step (stage, outcome);


-- ===========================================================================
--  AND WHILE WE ARE HERE: THE CONSTRAINT 180 GOT WRONG
-- ===========================================================================
--
--  ck_weakness_detector permits ('model', 'secret', 'dependency'). The
--  Detector union in src/types.ts has carried 'scanner' since the scanning
--  phase and 'host' since the posture detector, so both are types the
--  application can produce and the database would refuse.
--
--  Nothing has broken only because neither detector's findings are persisted
--  yet. The first INSERT would have failed with a constraint violation
--  naming a rule written before the code existed.
--
--  Widened here rather than in the phase that trips over it, because a
--  latent bug found while reading is cheaper than the same bug found at
--  three in the morning by an insert.
ALTER TABLE weakness
  DROP CONSTRAINT ck_weakness_detector;

ALTER TABLE weakness
  ADD CONSTRAINT ck_weakness_detector
      CHECK (detector IN ('model', 'secret', 'dependency', 'scanner', 'host'));
