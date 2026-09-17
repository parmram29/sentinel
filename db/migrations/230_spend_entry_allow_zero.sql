-- ===========================================================================
--  230  SPEND_ENTRY - allow a zero-dollar movement
-- ===========================================================================
--
--  THE BUG THIS FIXES
--    110 defined ck_spend_entry_amount as CHECK (amount_usd > 0), on the
--    reasonable assumption at the time that every movement of money is a
--    positive one. A locally served model broke that assumption.
--
--    A model run through Ollama on the operator's own hardware costs no money
--    per token, so 01-config/models.ts prices it at { input: 0, output: 0 }
--    (the budget governor refuses any model absent from PRICING, so a local
--    model MUST be tabulated, and its honest rate is zero). The worst-case
--    estimate for such a call is therefore 0, and holdSpend inserts a 'hold'
--    of 0 before the call even starts:
--
--        new row for relation "spend_entry" violates check constraint
--        "ck_spend_entry_amount"
--
--    The whole audit then fails - after the model has already produced a
--    perfectly good report - because the ledger refused to write down that it
--    cost nothing. charge and release would fail the same way with zeros.
--
--  WHY >= 0 AND NOT DROPPING THE CHECK
--    The check earns its place: a NEGATIVE amount is still a bug (a movement
--    is a magnitude, and direction is carried by `movement`, not by the sign
--    of the number). Zero is a legitimate magnitude - a free call is a real
--    thing that happened and belongs in an append-only ledger - so the fix is
--    to widen the floor by exactly one value, from > 0 to >= 0, not to remove
--    the guard. Negatives stay refused.
--
--  WHY A LEDGER ENTRY AT ALL FOR A FREE CALL
--    So the hold/charge/release lifecycle in 06-ai/budget-store.ts stays
--    uniform: every call holds, then charges or releases, and the code does
--    not branch on whether the model happened to be free. A zero row is the
--    honest record that an audit ran and cost nothing, which is exactly what
--    a local-model demo wants to be able to show.

ALTER TABLE spend_entry
  DROP CONSTRAINT ck_spend_entry_amount;

ALTER TABLE spend_entry
  ADD CONSTRAINT ck_spend_entry_amount CHECK (amount_usd >= 0);
