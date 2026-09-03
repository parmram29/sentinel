-- ===========================================================================
--  080  GUARD_EVENT - the permanent security event log
-- ===========================================================================
--
--  DEPTH 1. References ANALYST (020).
--
--  WHAT IT REPLACES
--    The ring buffer in src/server/02-observability/siem.ts. It holds 5,000
--    events in memory and drops the oldest to make room, then loses all of
--    them on restart.
--
--    That makes it a debugging convenience, not an audit trail. An audit
--    trail that forgets is not an audit trail; it is a log that happens to be
--    on screen when you are looking.
--
--  WHY detail IS jsonb WHEN 100 BREAKS ITS BLOB APART
--    This is the interesting decision in the whole schema, and it is the
--    opposite of the one made for WEAKNESS in 100.
--
--    Every event carries a genuinely different shape of detail: a barred
--    address has a reason, a throttle trip has a count, a blocked outbound
--    request has a hostname. Flattening that into columns would produce
--    thirty columns of which twenty-eight are null on any given row.
--
--    So the rule is not "never use a blob". The rule is:
--
--        NORMALISE WHAT YOU QUERY. KEEP WHOLE WHAT YOU ONLY DISPLAY.
--
--    Findings are queried - counted, filtered, sorted by severity - so in 100
--    they become rows. Event details are read whole, so they stay a document.
--    And jsonb, unlike a text blob, is still indexable, so keeping it whole
--    costs nothing in searchability.

CREATE TABLE guard_event
  ( guard_event_id  bigint       GENERATED ALWAYS AS IDENTITY
  , occurred_at     timestamptz  NOT NULL DEFAULT now()
  , gravity         text         NOT NULL
  , signal          text         NOT NULL
  , origin_address  inet
  , request_ref     text
  , analyst_id      bigint
  , detail          jsonb
  , CONSTRAINT pk_guard_event          PRIMARY KEY (guard_event_id)
  , CONSTRAINT fk_guard_event_analyst  FOREIGN KEY (analyst_id)
                                       REFERENCES analyst (analyst_id)
                                       ON DELETE SET NULL
  , CONSTRAINT ck_guard_event_gravity  CHECK (gravity IN ('INFO', 'WARN', 'HIGH', 'CRITICAL'))
  );

-- WHY ON DELETE SET NULL AND NOT CASCADE
--   Deleting an analyst must not erase the record of what happened. CASCADE
--   here would mean that anyone who could delete their own account could also
--   erase every security event they had ever caused - which is the single
--   most attractive feature you could accidentally build for an attacker.
--
--   SET NULL keeps the event and detaches the name. The history survives,
--   anonymised.
--
--   That also happens to be the standard answer to a real conflict: privacy
--   law says a person may demand deletion, while an audit obligation says the
--   record must be kept. Anonymise rather than delete satisfies both.

-- WHY THERE IS NO FOREIGN KEY ON origin_address
--   It would be natural to point this at ORIGIN_REPUTATION (040). It
--   deliberately does not. A foreign key would mean an event could not be
--   recorded for an address that has no reputation row yet - so the first
--   suspicious act from a brand new address, the one most worth recording,
--   would be rejected by the constraint.
--
--   Chapter 5 shows how to declare referential integrity. Knowing where NOT
--   to declare it is the same skill used in the other direction: a constraint
--   that would refuse to write the truth is the wrong constraint.

CREATE INDEX ix_guard_event_recent
    ON guard_event (occurred_at DESC);

-- The dashboard's default view: the most recent events, newest first.

CREATE INDEX ix_guard_event_gravity_recent
    ON guard_event (gravity, occurred_at DESC)
 WHERE gravity IN ('HIGH', 'CRITICAL');

-- Partial, because the query that matters during an incident is "show me the
-- serious events", and INFO rows outnumber CRITICAL ones by orders of
-- magnitude. Indexing only the severe rows keeps this index small enough to
-- stay useful precisely when the table is largest.

CREATE INDEX ix_guard_event_detail
    ON guard_event
 USING gin (detail);

-- A GIN index is the textbook index from the back of a book, applied to
-- JSON: instead of pages-per-word it records which rows contain which keys
-- and values. It is what makes
--
--     WHERE detail @> '{"reason": "honeypot"}'
--
-- fast across millions of rows, and it is the reason keeping detail as a
-- document costs nothing in searchability.
