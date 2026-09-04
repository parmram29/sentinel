-- ===========================================================================
--  030  SPEND_WINDOW - one budget ceiling for one period of time
-- ===========================================================================
--
--  WHY IT IS CREATED BEFORE SPEND_ENTRY (110)
--    SPEND_ENTRY carries a foreign key to this table. Parent before child,
--    every time - the rule from Chapter 5, Activity 1.
--
--  WHAT A WINDOW IS
--    One row per (scope, period). Two scopes exist today:
--      public_daily     what anonymous visitors may cost in one day
--      service_monthly  what the whole service may cost in one month
--
--  WHY THE RUNNING TOTAL LIVES HERE AND THE HISTORY LIVES IN SPEND_ENTRY
--    SPEND_ENTRY is append-only: every movement of money, never edited. That
--    is the receipts. This table is the balance on the front of the
--    statement. Both are kept because the receipts are what prove the
--    balance, and because summing ten thousand receipts on every request to
--    find out whether one more audit is affordable would be absurd.
--
--  THE TWO SEPARATE TOTALS - held versus spent
--    held_usd    approved but not yet billed: an audit is running and its
--                worst possible cost is being kept out of reach
--    charged_usd what the provider actually billed once the call returned
--
--    A petrol pump does exactly this. It holds an amount on the card before
--    you pump, because it cannot know what you will take, then settles the
--    real figure afterwards and releases the rest.
--
--    Between hold and charge the budget looks more spent than it is. That is
--    the safe direction to be wrong in. Wrong the other way means breaking a
--    cap that was promised.

CREATE TABLE spend_window
  ( spend_window_id  bigint         GENERATED ALWAYS AS IDENTITY
  , scope            text           NOT NULL
  , period_label     text           NOT NULL
  , ceiling_usd      numeric(12,6)  NOT NULL
  , held_usd         numeric(12,6)  NOT NULL DEFAULT 0
  , charged_usd      numeric(12,6)  NOT NULL DEFAULT 0
  , opened_at        timestamptz    NOT NULL DEFAULT now()
  , CONSTRAINT pk_spend_window          PRIMARY KEY (spend_window_id)
  , CONSTRAINT uq_spend_window_period   UNIQUE      (scope, period_label)
  , CONSTRAINT ck_spend_window_scope    CHECK       (scope IN ('public_daily', 'service_monthly'))
  , CONSTRAINT ck_spend_window_ceiling  CHECK       (ceiling_usd >  0)
  , CONSTRAINT ck_spend_window_held     CHECK       (held_usd    >= 0)
  , CONSTRAINT ck_spend_window_charged  CHECK       (charged_usd >= 0)
  );

-- WHY numeric(12,6) AND NOT A FLOATING POINT TYPE
--   0.1 + 0.2 does not equal 0.3 in binary floating point; it comes out as
--   0.30000000000000004. For a pixel position that is irrelevant. For a
--   budget cap the error accumulates across thousands of audits until the
--   books no longer balance.
--
--   numeric stores decimal digits exactly. Six decimal places is the right
--   scale here because a single audit can genuinely cost $0.000431.

-- WHY THE THREE >= 0 CHECKS
--   They are not defensive padding. They are the only thing standing between
--   a mistake in the release path and a NEGATIVE held total - which would
--   silently raise the effective budget instead of lowering it. A cap that
--   can be raised by a bug is not a cap.

-- WHY period_label IS text AND NOT date
--   It holds '2026-08-28' for a daily window and '2026-08' for a monthly one.
--   Those are different shapes, and forcing both into a date column would
--   mean storing the first day of the month and remembering, everywhere,
--   that it means the whole month.
