/**
 * ===========================================================================
 *  6.3  THE DURABLE BUDGET - hold, charge, release
 * ===========================================================================
 *
 *  MULTI-TENANT LEDGER (formerly RESUME(multi-tenant-ledger), now closed)
 *    The ceiling used to be ONE ceiling, for the operator who owns the API
 *    key - correct for one tenant and wrong the moment there is a second,
 *    who could spend the whole month's budget alone. Was paired with
 *    RESUME(multi-tenant-identity) in 2.6, closed first: fingerprintOf()
 *    salts by tenant, so two tenants no longer collide on one
 *    weakness_identity row.
 *
 *    Closed by adding a third scope, 'tenant_monthly' (migration 270),
 *    used two different ways depending on who pays - decided by the
 *    caller in 06-ai/budget.ts, not by anything here:
 *
 *      per-tenant quota    the operator's key pays. acquireBudget() holds
 *                          BOTH service_monthly AND tenant_monthly - the
 *                          operator's global ceiling still has to hold, or
 *                          a tenant could still exhaust the whole month.
 *      bring-your-own-key  the tenant's key pays. acquireBudget() skips
 *                          service_monthly/public_daily entirely and holds
 *                          only tenant_monthly, which becomes a rate-limit
 *                          guard rather than a cost control.
 *
 *    holdSpend/chargeSpend/releaseSpend below already took scope as a
 *    plain parameter, so the hold/charge/release lifecycle itself needed
 *    no change - only a tenantId to thread through the WHERE clause that
 *    picks which window, and the uq_spend_window_period_tenant constraint
 *    (270) that keeps two tenants' windows from colliding.
 *
 *  THE BUG THIS FILE EXISTS TO CLOSE
 *    The in-memory governor (6.2) does three things in a row:
 *
 *        1. read how much has been spent
 *        2. decide whether this audit fits under the cap
 *        3. spend
 *
 *    Two requests a millisecond apart both finish step 1 before either
 *    reaches step 3. Both read the same number, both pass step 2, both spend.
 *    Neither did anything wrong alone; the problem is that they overlapped.
 *
 *    Measured on a real database, twenty simultaneous claims of $0.10 against
 *    a $1.00 ceiling took it to $2.00 - twice the cap that was promised. The
 *    proof is db/verify/budget-race.sh, which runs both versions.
 *
 *  THE FIX IS A WHERE CLAUSE, NOT AN IF STATEMENT
 *    The check and the spend are the same UPDATE. PostgreSQL locks the row,
 *    so a second request WAITS and then re-evaluates against the updated
 *    total rather than a stale one. No room left means the UPDATE matches
 *    zero rows, and "zero rows updated" is the refusal.
 *
 *    No application if-statement is ever given the chance to make that
 *    decision, which means none of them can get it wrong.
 *
 *  HOLD, THEN CHARGE - AND WHY
 *    Admission is decided on the maximum a call COULD cost, never on what it
 *    probably will. So the worst case is HELD before the call and the real
 *    figure CHARGED after it, with the difference released.
 *
 *    A petrol pump does exactly this: it holds an amount on the card before
 *    you pump, because it cannot know what you will take, then settles the
 *    real figure and releases the rest.
 *
 *    Between hold and charge the budget looks more spent than it is. That is
 *    the safe direction. Wrong the other way means breaking a promised cap.
 *
 *  THIS ONE FAILS CLOSED, UNLIKE THE THROTTLE
 *    A database failure here REFUSES the audit.
 *
 *    3.1 and 4.3 deliberately fail open, because refusing every request over
 *    a storage blip turns a small problem into a total outage. The harm there
 *    is extra load. The harm HERE is real money on a real card, and the cap
 *    is a promise rather than a preference - so when the system cannot tell
 *    whether there is budget, the answer is no.
 *
 *    The same reasoning, applied to different stakes, gives opposite answers.
 *    Noticing that is the point.
 *
 *  EDIT THIS FILE WHEN
 *    - a new budget scope is needed
 *    - the hold/charge lifecycle changes
 */
import { hasDatabase, query, transaction } from "../02-data/pool.js";
import {
  MONTHLY_BUDGET_USD,
  PUBLIC_DAILY_BUDGET_USD,
  TENANT_MONTHLY_BUDGET_USD,
} from "../01-config/limits.js";

export type SpendScope = "public_daily" | "service_monthly" | "tenant_monthly";


export interface BudgetHold {
  windowId: number;
  scope: SpendScope;
  amountUsd: number;
}


export function periodLabel(scope: SpendScope, at = new Date()): string {
  const iso = at.toISOString();
  return scope === "public_daily" ? iso.slice(0, 10) : iso.slice(0, 7);
}

function ceilingFor(scope: SpendScope): number {
  if (scope === "public_daily") return PUBLIC_DAILY_BUDGET_USD;
  if (scope === "tenant_monthly") return TENANT_MONTHLY_BUDGET_USD;
  return MONTHLY_BUDGET_USD;
}


async function ensureWindow(
  scope: SpendScope,
  tenantId: number | null,
  ceilingOverrideUsd?: number,
): Promise<void> {
  await query(
    `INSERT INTO spend_window (scope, period_label, tenant_id, ceiling_usd)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT ON CONSTRAINT uq_spend_window_period_tenant DO NOTHING`,
    [scope, periodLabel(scope), tenantId, ceilingOverrideUsd ?? ceilingFor(scope)],
  );
}


export interface HoldOptions {
  // null/omitted for public_daily and service_monthly, which are never
  // tenant-scoped. Required in practice for tenant_monthly - the CHECK in
  // 270 refuses a tenant_monthly row with no tenant either way.
  tenantId?: number | null;

  // The caller's choice of ceiling for a window not seen before (270's
  // tenant_monthly is used two different ways - see budget.ts). Ignored
  // once the window already exists: ensureWindow only ever INSERTs, never
  // UPDATEs a ceiling, so an operator who raised one by hand is never
  // overwritten - same guarantee the "periods open themselves" tests
  // already pin for public_daily/service_monthly.
  ceilingUsd?: number;
}

export async function holdSpend(
  scope: SpendScope,
  amountUsd: number,
  options: HoldOptions = {},
): Promise<BudgetHold | null> {
  const tenantId = options.tenantId ?? null;
  await ensureWindow(scope, tenantId, options.ceilingUsd);

  return transaction(async (client) => {
    const held = await client.query<{ spend_window_id: string }>(
      `UPDATE spend_window
          SET held_usd = held_usd + $4
        WHERE scope        = $1
          AND period_label = $2
          AND tenant_id IS NOT DISTINCT FROM $3
          AND held_usd + charged_usd + $4 <= ceiling_usd
      RETURNING spend_window_id`,
      [scope, periodLabel(scope), tenantId, amountUsd],
    );


    if (held.rowCount === 0) return null;

    const windowId = Number(held.rows[0].spend_window_id);

    await client.query(
      `INSERT INTO spend_entry (spend_window_id, movement, amount_usd)
       VALUES ($1, 'hold', $2)`,
      [windowId, amountUsd],
    );

    return { windowId, scope, amountUsd };
  });
}


export async function chargeSpend(
  hold: BudgetHold,
  actualUsd: number,
  inspectionId?: number,
): Promise<void> {
  await transaction(async (client) => {
    await client.query(
      `UPDATE spend_window
          SET held_usd    = greatest(0, held_usd - $2)
            , charged_usd = charged_usd + $3
        WHERE spend_window_id = $1`,
      [hold.windowId, hold.amountUsd, actualUsd],
    );

    
    
    
    

    await client.query(
      `INSERT INTO spend_entry
         (spend_window_id, inspection_id, movement, amount_usd)
       VALUES ($1, $2, 'charge', $3)`,
      [hold.windowId, inspectionId ?? null, actualUsd],
    );
  });
}


export async function releaseSpend(hold: BudgetHold): Promise<void> {
  await transaction(async (client) => {
    await client.query(
      `UPDATE spend_window
          SET held_usd = greatest(0, held_usd - $2)
        WHERE spend_window_id = $1`,
      [hold.windowId, hold.amountUsd],
    );
    await client.query(
      `INSERT INTO spend_entry (spend_window_id, movement, amount_usd)
       VALUES ($1, 'release', $2)`,
      [hold.windowId, hold.amountUsd],
    );
  });
}


export async function remainingUsd(
  scope: SpendScope,
  tenantId: number | null = null,
): Promise<number> {
  if (!hasDatabase()) return ceilingFor(scope);
  await ensureWindow(scope, tenantId);

  // tenant_id has to be in the WHERE, not just the ON CONFLICT above: once
  // more than one tenant_monthly row can exist for the same period, "scope
  // and period alone" matches all of them and rows[0] would arbitrarily
  // pick one tenant's figure to report as another's.
  const rows = await query<{ available_usd: string }>(
    `SELECT available_usd
       FROM spend_position
      WHERE scope = $1 AND period_label = $2 AND tenant_id IS NOT DISTINCT FROM $3`,
    [scope, periodLabel(scope), tenantId],
  );
  return Number(rows[0]?.available_usd ?? 0);
}


