-- ===========================================================================
--  050  THROTTLE_BUCKET - request counters, one per address per window
-- ===========================================================================
--
--  WHAT IT REPLACES
--    The Map in src/server/04-http/rate-limit.ts. Same two failures as the
--    reputation map in 040: it forgets on restart, and each server copy keeps
--    its own, so a limit of 10 per minute becomes 40 per minute across four
--    copies. The limit was never the number written in the config; it was
--    that number multiplied by however many processes happened to be running.
--
--  THE ALGORITHM, AND ITS HONEST WEAKNESS
--    Fixed window. Each address gets a counter that resets at a fixed time.
--    A caller can send the full allowance at the end of one window and the
--    full allowance at the start of the next, achieving double the intended
--    rate in a short burst.
--
--    A sliding window or token bucket closes that. Neither is worth the
--    complexity here, because the ceiling that actually protects the API bill
--    is the dollar budget in 030, not the request count.
--
--  THE COST OF THIS CHANGE, STATED PLAINLY
--    This is SLOWER than the Map it replaces. Every throttled request now
--    makes a database round trip. At this service's traffic that is
--    irrelevant. At serious volume it is the first thing that should move to
--    a purpose-built store. Writing that down now is cheaper than discovering
--    it later, and a design whose limits are documented is worth more than
--    one that pretends to have none.

CREATE TABLE throttle_bucket
  ( bucket_key     text         NOT NULL
  , hit_count      integer      NOT NULL DEFAULT 0
  , window_ends_at timestamptz  NOT NULL
  , CONSTRAINT pk_throttle_bucket        PRIMARY KEY (bucket_key)
  , CONSTRAINT ck_throttle_bucket_count  CHECK (hit_count >= 0)
  );

-- WHY THE KEY IS ONE COMPOSED text COLUMN
--   bucket_key is address + route + window start, joined. It could have been
--   three columns with a composite primary key, and that would be more
--   normalised. It is one column because this table is a cache of counters
--   with a lifespan measured in minutes - nothing joins to it, nothing
--   reports on it, and no query ever asks "all buckets for this route".
--
--   Chapter 5 teaches the mechanics of keys. Choosing between them is
--   judgement: normalise what will be queried, compose what will only ever be
--   looked up whole. The opposite call is made in 100, where findings become
--   real rows precisely because they WILL be queried.

CREATE INDEX ix_throttle_bucket_expiry
    ON throttle_bucket (window_ends_at);

-- This index serves the cleanup job, not the request path. Expired buckets
-- are pure garbage within the minute, and a table nothing ever deletes from
-- grows without limit. A DELETE without this index would scan every row.
