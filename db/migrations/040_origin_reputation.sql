-- ===========================================================================
--  040  ORIGIN_REPUTATION - what an address has done, and whether it is barred
-- ===========================================================================
--
--  WHY IT SITS HERE IN THE SEQUENCE
--    It has no foreign keys at all, so it could technically be created at any
--    point. It is placed among the other parentless tables so the sequence
--    reads in one direction: everything that depends on nothing, then
--    everything that depends on those, and so on. A reader can stop at any
--    file and know that nothing after it was needed to get this far.
--
--  WHAT IT REPLACES
--    src/server/03-security/reputation.ts holds blockedIPs and strikeMap as
--    JavaScript Maps. Those live in one process's memory, which means two
--    things that are both bad:
--
--      1. A restart forgets every block. An attacker barred a minute ago is
--         welcome again the moment a deploy finishes.
--      2. Behind a load balancer each copy of the server keeps its own map,
--         so an address blocked on one copy walks straight into the next.
--
--    A table fixes both, because there is only one of it.
--
--  WHY inet AND NOT text
--    PostgreSQL has a real address type. It validates the format on write,
--    handles IPv4 and IPv6 without special cases, and supports containment
--    operators, so "is this address inside a subnet I have barred" is a
--    query rather than a string-parsing exercise.

CREATE TABLE origin_reputation
  ( origin_address   inet         NOT NULL
  , strike_count     smallint     NOT NULL DEFAULT 0
  , barred_from      timestamptz
  , barred_until     timestamptz
  , bar_reason       text
  , last_change_at   timestamptz  NOT NULL DEFAULT now()
  , CONSTRAINT pk_origin_reputation          PRIMARY KEY (origin_address)
  , CONSTRAINT ck_origin_reputation_strikes  CHECK (strike_count >= 0)
  , CONSTRAINT ck_origin_reputation_bar_span CHECK (barred_until IS NULL OR barred_from IS NOT NULL)
  , CONSTRAINT ck_origin_reputation_bar_order CHECK (barred_until IS NULL OR barred_until > barred_from)
  );

-- WHY THE PRIMARY KEY IS THE ADDRESS ITSELF
--   Chapter 5: a primary key identifies each instance of an entity uniquely.
--   An address already does that. Adding a surrogate id would create a second
--   way to identify the same row and allow the same address to be stored
--   twice, which is precisely the bug this table exists to prevent.

-- ck_origin_reputation_bar_span AND ck_origin_reputation_bar_order
--   These encode a rule that would otherwise live only in application code
--   and only in the developer's memory: a bar that ends must have started,
--   and it must end after it started. A row saying an address was barred
--   until last Tuesday and never barred at all is not data, it is a bug that
--   has already been written to disk.

-- THE STRIKE INCREMENT IS ONE STATEMENT, NOT TWO
--   The application must never read the count and then write count + 1. Two
--   simultaneous strikes would both read 2, both write 3, and an address that
--   earned its third strike would sit at three forever. Instead:
--
--     INSERT INTO origin_reputation (origin_address, strike_count)
--     VALUES ($1, 1)
--     ON CONFLICT ON CONSTRAINT pk_origin_reputation
--     DO UPDATE SET strike_count   = origin_reputation.strike_count + 1
--                 , last_change_at = now()
--     RETURNING strike_count;
--
--   Insert if new, increment if present, with no gap in between. This is the
--   same shape as the budget statement in 110 and the throttle statement in
--   050. One idea, three places: never separate a check from the action it
--   authorises.

CREATE INDEX ix_origin_reputation_barred_until
    ON origin_reputation (barred_until)
 WHERE barred_until IS NOT NULL;

-- WHY THE INDEX IS PARTIAL
--   The only query it serves is "which bars have expired and can be cleared".
--   Rows that were never barred can never answer that, so indexing them wastes
--   space and slows every write. A partial index covers the rows a query can
--   actually return, and nothing else.
