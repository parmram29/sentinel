-- ===========================================================================
--  REBUILD - drop everything, so the migration sequence can be re-run
-- ===========================================================================
--
--  WHY THIS FILE EXISTS
--    Chapter 5, "Using SQL scripts": "To avoid errors when this file is
--    re-run, it is customary to place a series of DROP TABLE statements at
--    the beginning of the file, one for each table that is to be created. In
--    this way you can re-run the script file with no problems."
--
--    That is exactly this file's job during development, when the schema is
--    still changing shape several times a day.
--
--  READ THIS BEFORE RUNNING IT
--    Chapter 5 is blunt about DROP: "It is deceptively easy to issue this
--    command, and unlike most systems one encounters today, there is no
--    prompt at all about whether you wish to proceed."
--
--    There is no prompt here either. This destroys every row. It belongs on a
--    development database and nowhere else, which is why it is NOT one of the
--    numbered migrations - a migration runner applies whatever it finds in
--    that directory, and this must never be applied by accident.
--
--  THE ORDER IS THE CREATE ORDER, REVERSED - AND THAT IS NOT COSMETIC
--    Creating goes parent first, because a foreign key cannot reference a
--    table that does not exist yet.
--
--    Dropping goes CHILD first, for the mirror-image reason: PostgreSQL will
--    refuse to drop a table while another table's foreign key still points at
--    it. Drop ANALYST while ACCESS_GRANT references it and you get
--
--      ERROR: cannot drop table analyst because other objects depend on it
--
--    The same dependency graph, walked in the opposite direction.
--
--  WHY NOT JUST USE CASCADE
--    DROP TABLE ... CASCADE would remove the dependants silently and make the
--    ordering unnecessary. It is left out deliberately: writing the order by
--    hand means this file breaks loudly the day someone adds a table and
--    forgets it here, instead of quietly dropping more than was intended.
--
--  WHY IF EXISTS ON EVERY LINE
--    The first run on a fresh database has nothing to drop. Chapter 5 accepts
--    the resulting errors and says they "can be ignored". They do not have to
--    be: IF EXISTS makes the first run clean, so a genuine error in this file
--    is never lost in a wall of expected ones.

-- Views first of all. They depend on tables; nothing depends on them.
DROP VIEW IF EXISTS spend_position;
DROP VIEW IF EXISTS engagement_report;
DROP VIEW IF EXISTS weakness_digest;

-- Depth 3 - the leaves.
DROP TABLE IF EXISTS spend_entry;
DROP TABLE IF EXISTS weakness;

-- Depth 2.
DROP TABLE IF EXISTS inspection;

-- Depth 1.
DROP TABLE IF EXISTS guard_event;
DROP TABLE IF EXISTS engagement;
DROP TABLE IF EXISTS access_grant;

-- Depth 0 - the roots, last.
DROP TABLE IF EXISTS throttle_bucket;
DROP TABLE IF EXISTS origin_reputation;
DROP TABLE IF EXISTS spend_window;
DROP TABLE IF EXISTS analyst;

-- The runner's own bookkeeping, so the next run replays from the beginning.
DROP TABLE IF EXISTS schema_revision;

-- The extension is deliberately left installed. It is shared with any other
-- schema in the database and is not this schema's to remove.
