-- ===========================================================================
--  100  WEAKNESS - one security problem found by one inspection
-- ===========================================================================
--
--  DEPTH 3. THE DEEPEST TABLE IN THE SCHEMA.
--    analyst -> engagement -> inspection -> weakness
--
--    Four files had to run before this one could. Chapter 5, Activity 1, all
--    the way down.
--
--  WHY "weakness"
--    It is the industry's own word: CWE is the Common Weakness Enumeration,
--    the standard catalogue this kind of finding is classified against.
--    "finding" describes the act of noticing. "weakness" describes the thing
--    that is actually wrong, and it lines up with a taxonomy that already
--    exists rather than inventing private vocabulary.
--
--  WHY THIS TABLE EXISTS AT ALL
--    Today the whole report is one JSON document. That is a shoebox of
--    receipts: everything is in there, and no question can be answered
--    without tipping it out.
--
--    As rows, the questions become one line of SQL each:
--
--      every critical weakness ever found
--      how many were found this month
--      which category recurs most often
--      has this same weakness been reported before
--
--    None of those are possible against a blob. All of them are the point of
--    the tool.

CREATE TABLE weakness
  ( weakness_id      bigint    GENERATED ALWAYS AS IDENTITY
  , inspection_id    bigint    NOT NULL
  , position_in_run  smallint  NOT NULL
  , gravity          text      NOT NULL
  , gravity_order    smallint  NOT NULL
  , category         text      NOT NULL
  , summary          text      NOT NULL
  , remedy           text      NOT NULL
  , offending_code   text
  , remedy_steps     text[]
  , CONSTRAINT pk_weakness             PRIMARY KEY (weakness_id)
  , CONSTRAINT fk_weakness_inspection  FOREIGN KEY (inspection_id)
                                       REFERENCES inspection (inspection_id)
                                       ON DELETE CASCADE
  , CONSTRAINT uq_weakness_position    UNIQUE      (inspection_id, position_in_run)
  , CONSTRAINT ck_weakness_gravity     CHECK (gravity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'))
  , CONSTRAINT ck_weakness_order       CHECK (gravity_order BETWEEN 0 AND 4)
  , CONSTRAINT ck_weakness_order_match CHECK
      ( ( gravity = 'CRITICAL' AND gravity_order = 0 )
     OR ( gravity = 'HIGH'     AND gravity_order = 1 )
     OR ( gravity = 'MEDIUM'   AND gravity_order = 2 )
     OR ( gravity = 'LOW'      AND gravity_order = 3 )
     OR ( gravity = 'INFO'     AND gravity_order = 4 ) )
  );

-- gravity_order: THE BUG THIS COLUMN PREVENTS
--   Sort by the gravity text and the database sorts it alphabetically:
--
--       CRITICAL, HIGH, INFO, LOW, MEDIUM
--
--   INFO above MEDIUM. LOW above MEDIUM. In a security tool, the most
--   dangerous findings buried beneath informational ones - silently, because
--   the sort did not fail. It did exactly what it was asked. It was asked the
--   wrong question.
--
--   So the severity is stored twice: once as the word a human reads, once as
--   the number a machine sorts by. Order by the number, display the word.
--
-- AND ck_weakness_order_match IS WHY STORING IT TWICE IS SAFE
--   Two columns describing one fact can disagree. One bad insert writes
--   'CRITICAL' with order 4 and that weakness sorts to the bottom of every
--   report forever, looking entirely normal on screen.
--
--   The constraint makes disagreement impossible to write. This is the honest
--   answer to the objection that this column is denormalised: it is, and the
--   redundancy is contained by a constraint rather than by hoping.

-- position_in_run AND uq_weakness_position
--   Rows in a table have no inherent order. None. A SELECT without ORDER BY
--   may return rows in any order, and that order can change when the planner
--   changes its mind about how to read the table.
--
--   The model returned its findings in a deliberate sequence, and that
--   sequence is information. position_in_run preserves it; the UNIQUE
--   constraint stops a retry from writing position 3 twice.

-- WHY remedy_steps IS AN ARRAY WHILE THE WEAKNESSES THEMSELVES ARE ROWS
--   The same rule as in 080, applied within a single table. Weaknesses are
--   counted, filtered and sorted, so they are rows. The steps of one remedy
--   are only ever printed in order, start to finish. Nothing will ever ask
--   "find every weakness whose third step mentions X".
--
--   Normalising everything is as much a mistake as normalising nothing.
--   Knowing which is which is the actual skill Chapter 5's mechanics are in
--   service of.

CREATE INDEX ix_weakness_inspection_gravity
    ON weakness (inspection_id, gravity_order);

-- One report, worst first. This is the index the report screen lives on, and
-- it is the reason severity-first triage is possible at all: the ordering the
-- interface needs is the order the index already holds.

CREATE INDEX ix_weakness_gravity_recent
    ON weakness (gravity_order, weakness_id DESC)
 WHERE gravity_order <= 1;

-- Partial, covering CRITICAL and HIGH only - the cross-inspection question
-- "what is seriously wrong anywhere right now". LOW and INFO rows will always
-- dominate the table and would only make this index bigger and slower for the
-- one query where speed genuinely matters.

CREATE INDEX ix_weakness_category
    ON weakness (category);

-- "Which kind of problem does this codebase keep producing." The question a
-- report can only ask once findings are rows.
