-- ===========================================================================
--  270  TENANT BUDGET - a per-tenant ceiling beside the operator's own
-- ===========================================================================
--
--  WHY THIS CLOSES RESUME(multi-tenant-ledger)
--    spend_window (030) has ONE service_monthly row: the operator's own
--    ceiling, for the operator's own provider key. With more than one
--    tenant that is not enough on its own - the first tenant with a large
--    repository could spend the whole month's ceiling, and everybody
--    after them, operator included, would be refused. See
--    06-ai/budget-store.ts and docs/design-notes/multi-tenancy.md.
--
--  BOTH PAYMENT MODELS LIVE IN THIS ONE SCOPE
--    'tenant_monthly' is used two different ways, decided by the caller
--    (06-ai/budget.ts), not by anything in this schema:
--
--      per-tenant quota   the operator's key pays. This window is a REAL
--                         cost-exposure ceiling, held ALONGSIDE
--                         service_monthly - both must have room, or a
--                         tenant could still spend the operator's whole
--                         month even though their own slice looks fine.
--
--      bring-your-own-key the tenant's key pays. service_monthly is never
--                         touched at all - it is not the operator's money.
--                         This window becomes a rate-limit / abuse guard
--                         instead of a cost control, which is why its
--                         ceiling can be a much larger number without
--                         meaning anything different.
--
--  WHY tenant_id IS NOT JUST NULLABLE BUT CHECKED AGAINST scope
--    A tenant_monthly row with no tenant would be a budget belonging to
--    nobody that anybody could spend from. A public_daily or
--    service_monthly row WITH a tenant would be equally wrong the other
--    way - whose ceiling would it even be. ck_spend_window_tenant_scope
--    makes the mismatch impossible to insert rather than a convention to
--    remember.
--
--  WHY THE NEW UNIQUE CONSTRAINT IS ADDED BEFORE THE OLD ONE IS DROPPED
--    Same race 260 avoids for weakness_identity: reverse the order and
--    there is a window, between the DROP and the ADD, where nothing
--    enforces uniqueness at all - two concurrent first-holds for the same
--    tenant and period could both decide they are the first and both
--    insert. Creating the replacement first means the old constraint is
--    only ever dropped once something equally strong already stands in
--    for it. ensureWindow()'s ON CONFLICT already relies on exactly this
--    kind of constraint existing without a gap.
--
--  WHY RESTRICT HERE, WHEN 260 USES CASCADE FOR FINDINGS
--    260's CASCADE on weakness_identity/inspection is deliberate: deleting
--    a tenant's account is a request to remove their vulnerable code, not
--    anonymise it. Money is different. A spend_window/spend_entry row is
--    financial history - what was actually billed - and deleting a
--    tenant must not make that silently disappear or attach itself to
--    nobody. RESTRICT means the delete fails loudly if billing history
--    exists, forcing it to be archived deliberately first, exactly as
--    docs/design-notes/multi-tenancy.md's point 5 calls for.

ALTER TABLE spend_window
  ADD COLUMN tenant_id bigint;

ALTER TABLE spend_window
  ADD CONSTRAINT fk_spend_window_tenant
      FOREIGN KEY (tenant_id)
      REFERENCES tenant (tenant_id)
      ON DELETE RESTRICT;

-- THE REPLACEMENT, ADDED FIRST.
--   (scope, period_label, tenant_id): two different tenants both opening
--   their first tenant_monthly window in the same month must not collide
--   on period_label alone. NULLS NOT DISTINCT keeps public_daily and
--   service_monthly - both always NULL-tenant - exactly as unique as they
--   were before this migration.
ALTER TABLE spend_window
  ADD CONSTRAINT uq_spend_window_period_tenant
      UNIQUE NULLS NOT DISTINCT (scope, period_label, tenant_id);

-- THE ORIGINAL, DROPPED SECOND, NOW THAT ITS REPLACEMENT IS LIVE.
ALTER TABLE spend_window
  DROP CONSTRAINT uq_spend_window_period;

ALTER TABLE spend_window
  DROP CONSTRAINT ck_spend_window_scope;

ALTER TABLE spend_window
  ADD CONSTRAINT ck_spend_window_scope
      CHECK (scope IN ('public_daily', 'service_monthly', 'tenant_monthly'));

ALTER TABLE spend_window
  ADD CONSTRAINT ck_spend_window_tenant_scope
      CHECK ( (scope =  'tenant_monthly' AND tenant_id IS NOT NULL)
           OR (scope <> 'tenant_monthly' AND tenant_id IS NULL) );

CREATE INDEX ix_spend_window_tenant
    ON spend_window (tenant_id)
 WHERE tenant_id IS NOT NULL;

-- spend_position (120.3) is the one place every screen asks "how much is
-- left" - it has to carry tenant_id too, or a tenant's own budget display
-- cannot tell its window apart from another tenant's in the same month.
-- Appended at the end of the column list: CREATE OR REPLACE VIEW can add a
-- column this way without dropping the view, but cannot reorder or remove
-- the existing ones.
CREATE OR REPLACE VIEW spend_position AS
SELECT scope
     , period_label
     , ceiling_usd
     , held_usd
     , charged_usd
     , ceiling_usd - held_usd - charged_usd                       AS available_usd
     , round(100 * (held_usd + charged_usd) / ceiling_usd, 2)     AS consumed_pct
     , tenant_id
  FROM spend_window;
