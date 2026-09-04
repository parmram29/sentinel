-- ===========================================================================
--  070  ENGAGEMENT - one continuing body of audit work
-- ===========================================================================
--
--  DEPTH 1. References ANALYST (020).
--
--  WHAT AN ENGAGEMENT IS
--    A codebase usually arrives in several parts. Without grouping, those
--    audits read as unrelated rows in a flat list instead of one continuing
--    report. An engagement ties them together.
--
--    The word is borrowed from the security industry on purpose: a firm is
--    hired for an engagement, and everything found during it belongs to that
--    engagement. It is the right noun, and it is not "session".
--
--  WHAT IT REPLACES
--    The sessionId in src/client/05-history/useAuditHistory.ts, which lives
--    in localStorage. That has three consequences the browser hides well:
--    the grouping is lost when site data is cleared, it does not follow the
--    analyst to another machine, and the server - the only thing that can
--    actually enforce anything - has never heard of it.
--
--  WHY analyst_id IS NULLABLE HERE
--    An anonymous visitor in demo mode produces real engagements with no
--    account behind them. Chapter 5 covers this exactly: a foreign key value
--    "must either equal a value of the corresponding primary key, or be
--    null". Null is the correct representation of "there is genuinely no
--    analyst", and the Anatomy paper's section I makes the same point from
--    the other side - null is the absence of a value, not a zero and not an
--    empty string.
--
--    The cost is real and worth naming: every query touching this column has
--    to decide what null means for it. That is the price of representing
--    absence honestly, and it is cheaper than inventing a fake anonymous
--    analyst row that every report then has to remember to exclude.

CREATE TABLE engagement
  ( engagement_id  bigint       GENERATED ALWAYS AS IDENTITY
  , public_ref     uuid         NOT NULL DEFAULT gen_random_uuid()
  , analyst_id     bigint
  , title          text
  , opened_at      timestamptz  NOT NULL DEFAULT now()
  , closed_at      timestamptz
  , CONSTRAINT pk_engagement           PRIMARY KEY (engagement_id)
  , CONSTRAINT uq_engagement_ref       UNIQUE      (public_ref)
  , CONSTRAINT fk_engagement_analyst   FOREIGN KEY (analyst_id)
                                       REFERENCES analyst (analyst_id)
                                       ON DELETE CASCADE
  , CONSTRAINT ck_engagement_lifespan  CHECK (closed_at IS NULL OR closed_at >= opened_at)
  );

CREATE INDEX ix_engagement_analyst_recent
    ON engagement (analyst_id, opened_at DESC);

-- WHY THE COLUMN ORDER IN THIS INDEX IS NOT ARBITRARY
--   An index is ordered by its first column, then within that by its second -
--   the way a phone book is ordered by surname, then by first name.
--
--   The query is always "this analyst's engagements, newest first". Grouping
--   by analyst first puts one analyst's rows together, and the DESC on the
--   date means the newest are already in the order the screen wants, so
--   PostgreSQL can read the first ten and stop.
--
--   Written the other way round - (opened_at DESC, analyst_id) - the index
--   would be ordered by date across every analyst in the system, and finding
--   one analyst's rows would mean walking through everyone else's.
