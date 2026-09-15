-- ===========================================================================
--  220  EVENTS:INGEST SCOPE - let a machine ship logs, and nothing more
-- ===========================================================================
--
--  WHY THIS IS A MIGRATION AND NOT JUST A CODE CHANGE
--    140 explains it best, and this file exists because of that explanation.
--    The set of scopes a service token may hold is written into a CHECK
--    constraint as well as into SCOPES in token.ts, deliberately, so that the
--    DATABASE refuses an unrecognised scope even if the application code is
--    wrong. Widening the boundary therefore takes a reviewed migration, which
--    is this. Editing token.ts alone would let the code mint a scope the
--    database would then reject on insert - a failure at exactly the wrong
--    moment.
--
--  WHAT IT ADDS, AND WHAT IT DELIBERATELY DOES NOT
--    events:ingest lets an automated agent POST log events (migration 210,
--    the /api/events route). It does NOT grant reading or searching those
--    events, and it comes nowhere near command execution - 140's central
--    point, that no scope reaches /api/execute, is untouched. A log shipper
--    that is compromised can write events, which is noise an analyst can see
--    and filter, not a shell on the host.
--
--  EDIT THIS FILE WHEN
--    - never. Add a new scope in a new migration, the same way this one does,
--      so the audit trail of who could do what and since when stays intact.

ALTER TABLE service_token
  DROP CONSTRAINT ck_service_token_scopes;

ALTER TABLE service_token
  ADD CONSTRAINT ck_service_token_scopes CHECK
    ( cardinality(scopes) > 0
      AND scopes <@ ARRAY['audit:run', 'audit:read', 'scan:url', 'events:ingest']::text[] );
