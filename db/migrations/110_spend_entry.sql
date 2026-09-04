-- ===========================================================================
--  110  SPEND_ENTRY - the append-only record of every movement of money
-- ===========================================================================
--
--  DEPTH 3. References SPEND_WINDOW (030) and INSPECTION (090).
--    It comes last of the tables because it is the only one that depends on
--    two separate branches of the schema at once - the money branch and the
--    work branch. Nothing can be written here until both exist.
--
--  WHY AN APPEND-ONLY LEDGER
--    Rows are inserted and never updated or deleted. That is how accounting
--    has worked for six centuries, and the reason is that a running total you
--    cannot reconstruct is a running total you cannot trust. When the balance
--    in SPEND_WINDOW looks wrong, these rows are what explain how it got
--    there.

CREATE TABLE spend_entry
  ( spend_entry_id   bigint         GENERATED ALWAYS AS IDENTITY
  , spend_window_id  bigint         NOT NULL
  , inspection_id    bigint
  , movement         text           NOT NULL
  , amount_usd       numeric(12,6)  NOT NULL
  , recorded_at      timestamptz    NOT NULL DEFAULT now()
  , CONSTRAINT pk_spend_entry            PRIMARY KEY (spend_entry_id)
  , CONSTRAINT fk_spend_entry_window     FOREIGN KEY (spend_window_id)
                                         REFERENCES spend_window (spend_window_id)
                                         ON DELETE RESTRICT
  , CONSTRAINT fk_spend_entry_inspection FOREIGN KEY (inspection_id)
                                         REFERENCES inspection (inspection_id)
                                         ON DELETE SET NULL
  , CONSTRAINT ck_spend_entry_movement   CHECK (movement IN ('hold', 'charge', 'release'))
  , CONSTRAINT ck_spend_entry_amount     CHECK (amount_usd > 0)
  );

-- ON DELETE RESTRICT ON THE WINDOW - THE THIRD DIFFERENT ANSWER
--   Chapter 5 gives the syntax for foreign keys. This schema now uses three
--   different deletion rules for three different relationships, and the
--   difference is the entire design:
--
--     CASCADE   (060, 100)  the child is meaningless alone - remove it
--     SET NULL  (080, 090)  the record must survive its owner - anonymise it
--     RESTRICT  (here)      refuse the delete outright
--
--   RESTRICT means PostgreSQL will not allow a spend window to be deleted
--   while any ledger entry references it. Financial history is not something
--   a careless query gets to remove, and Chapter 5 is blunt about how easy
--   those queries are to issue: DROP and DELETE ask no questions at all.
--   This constraint is the question the database asks on their behalf.

CREATE INDEX ix_spend_entry_window_recent
    ON spend_entry (spend_window_id, recorded_at DESC);

-- Reconstructing a window's balance from its receipts, newest first.

CREATE INDEX ix_spend_entry_inspection
    ON spend_entry (inspection_id)
 WHERE inspection_id IS NOT NULL;

-- "What did this one inspection actually cost, hold through settlement."


-- ===========================================================================
--  THE STATEMENT THIS WHOLE TABLE EXISTS TO MAKE POSSIBLE
-- ===========================================================================
--
--  THE BUG IN THE CODE THIS REPLACES
--    src/server/06-ai/budget.ts currently does three things in a row:
--
--        1. read how much has been spent
--        2. decide whether this inspection fits under the cap
--        3. spend
--
--    Two requests arriving a millisecond apart both complete step 1 before
--    either reaches step 3. Both read the same number. Both pass step 2. Both
--    spend. Neither did anything wrong on its own; the problem is that they
--    overlapped. This is a race condition, and it is the same shape as two
--    cash machines each approving an $80 withdrawal from a $100 account.
--
--  THE FIX IS NOT AN IF STATEMENT. IT IS A WHERE CLAUSE.
--
--    BEGIN;
--
--    UPDATE spend_window
--       SET held_usd = held_usd + :worst_case
--     WHERE scope        = 'service_monthly'
--       AND period_label = :period
--       AND held_usd + charged_usd + :worst_case <= ceiling_usd
--    RETURNING spend_window_id;
--
--    -- ZERO ROWS RETURNED MEANS REFUSED. ROLL BACK AND SAY SO.
--
--    INSERT INTO spend_entry (spend_window_id, inspection_id, movement, amount_usd)
--    VALUES (:spend_window_id, :inspection_id, 'hold', :worst_case);
--
--    COMMIT;
--
--  WHY THAT CLOSES THE RACE
--    The check and the spend are the same statement, so there is no gap
--    between them for a second request to slip into.
--
--    When PostgreSQL updates a row it locks that row. A second request
--    arriving at the same instant does not read a stale number - it waits,
--    and when the lock releases it re-evaluates the WHERE against the
--    already-updated total. If no room remains, its UPDATE matches zero rows.
--
--    "Zero rows updated" is the refusal signal. No application if-statement
--    is ever given the chance to make that decision, which means no
--    application if-statement can ever get it wrong.
--
--  THE THREE MOVEMENTS
--    hold     before the call, for the worst the call COULD cost
--    charge   after it returns, for what it ACTUALLY cost
--    release  if it failed, returning the held amount
--
--    Admission is decided on the maximum a call could cost, never on what it
--    will probably cost. Being wrong high means being slightly conservative
--    for a few seconds. Being wrong low means breaking a cap that was
--    promised. Only one of those is recoverable.
