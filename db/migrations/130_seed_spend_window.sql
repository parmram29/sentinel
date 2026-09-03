-- ===========================================================================
--  130  SEED - the two budget windows the service starts with
-- ===========================================================================
--
--  WHY DATA COMES LAST
--    Chapter 5 separates DDL, which creates structure, from DML, which puts
--    rows into it. Nothing can be inserted into a table that does not exist,
--    so every INSERT in this sequence lives after every CREATE. The Anatomy
--    paper makes the same point about teaching order: statements have to be
--    met in an order where each one can build on the last.
--
--  WHY THIS SEED IS NECESSARY RATHER THAN CONVENIENT
--    The budget statement in 110 is an UPDATE. An UPDATE that matches no row
--    changes nothing and reports zero rows affected - which is precisely the
--    signal that means REFUSED.
--
--    So a missing window does not crash. It silently refuses every
--    inspection, and the service looks broken in a way whose cause is
--    nowhere in the logs. Creating the rows here means the first request of
--    the month meets a window that already exists.
--
--  WHY ON CONFLICT DO NOTHING
--    Chapter 5 notes that re-running a script raises errors on work already
--    done. This file must be safe to re-run: it will be, every time a
--    deployment applies migrations against a database that already has them.
--    DO NOTHING makes re-running a no-op instead of an error.
--
--    It also means this file will never overwrite a ceiling that an operator
--    has since raised by hand - which a plain INSERT ... ON CONFLICT DO
--    UPDATE would quietly undo on the next deploy.

INSERT INTO spend_window (scope, period_label, ceiling_usd)
VALUES ('service_monthly', to_char(now(), 'YYYY-MM'),    10.000000)
     , ('public_daily',    to_char(now(), 'YYYY-MM-DD'),  1.000000)
ON CONFLICT ON CONSTRAINT uq_spend_window_period
DO NOTHING;

-- NOTE THE CONSTRAINT IS NAMED IN THE CONFLICT TARGET
--   ON CONFLICT (scope, period_label) would also work. Naming the constraint
--   states which rule is being relied on, so if someone later changes what is
--   unique about a window, this statement fails loudly at deploy time instead
--   of silently starting to insert duplicates.
--
--   This is the payoff Chapter 5 promises for naming constraints: "if you
--   later wish to refer to the foreign key constraint... providing your own
--   name at the point you enter the CREATE TABLE statement will make this
--   much easier." Referring to it is not hypothetical. It is right here.

-- WHY THE CEILINGS ARE $10 AND $1
--   They match the limits already in src/server/01-config/limits.ts. Later
--   windows are opened by the same job that rolls the period over, taking
--   their ceilings from configuration rather than from this file - this seed
--   exists to make the very first run work, not to be the permanent source of
--   the numbers.
