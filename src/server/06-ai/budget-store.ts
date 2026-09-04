/**
 * ===========================================================================
 *  6.3  THE DURABLE BUDGET - hold, charge, release
 * ===========================================================================
 *
 *  RESUME(multi-tenant-ledger) PARKED
 *    The ceiling here is ONE ceiling, for the operator who owns the API key.
 *    With more than one tenant that becomes a question this file cannot
 *    answer on its own: does each tenant bring a key, or does the operator
 *    pay and meter them separately? The first needs key storage per tenant;
 *    the second needs a per-tenant window beside the global one, and the
 *    hold/charge pair has to respect both or a tenant can spend the whole
 *    month.
 *
 *    Paired with RESUME(multi-tenant-identity) in 2.6. Neither is worth
 *    doing without the other.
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
} from "../01-config/limits.js";

export type SpendScope = "public_daily" | "service_monthly";

/** A claim on the budget. Must be settled or released - never abandoned. */
export interface BudgetHold {
  windowId: number;
  scope: SpendScope;
  amountUsd: number;
}

/** The period label for a scope, right now. */
export function periodLabel(scope: SpendScope, at = new Date()): string {
  const iso = at.toISOString();
  return scope === "public_daily" ? iso.slice(0, 10) : iso.slice(0, 7);
}

function ceilingFor(scope: SpendScope): number {
  return scope === "public_daily" ? PUBLIC_DAILY_BUDGET_USD : MONTHLY_BUDGET_USD;
}

/**
 * Make sure the window for right now exists.
 *
 * WHY THIS IS HOW PERIODS ROLL OVER
 *   There is no scheduled job that opens next month's window. The first
 *   request of a new period creates it, so a rollover cannot be missed
 *   because a cron did not fire or a server was asleep at midnight.
 *
 *   That matters more than it sounds. holdSpend below is an UPDATE, and an
 *   UPDATE that matches no row reports zero rows changed - which is exactly
 *   the signal for REFUSED. So a missing window would not crash; it would
 *   silently refuse every audit, and the service would look broken with
 *   nothing in the logs explaining why.
 *
 * ON CONFLICT DO NOTHING, never DO UPDATE: an operator who raised a ceiling
 * by hand must not have it quietly reset by the next request.
 */
async function ensureWindow(scope: SpendScope): Promise<void> {
  await query(
    `INSERT INTO spend_window (scope, period_label, ceiling_usd)
     VALUES ($1, $2, $3)
     ON CONFLICT ON CONSTRAINT uq_spend_window_period DO NOTHING`,
    [scope, periodLabel(scope), ceilingFor(scope)],
  );
}

/**
 * Claim `amountUsd` against a scope. Returns a hold, or null if refused.
 *
 * The whole decision is the WHERE clause of one UPDATE. See the header.
 */
export async function holdSpend(
  scope: SpendScope,
  amountUsd: number,
): Promise<BudgetHold | null> {
  await ensureWindow(scope);

  return transaction(async (client) => {
    const held = await client.query<{ spend_window_id: string }>(
      `UPDATE spend_window
          SET held_usd = held_usd + $3
        WHERE scope        = $1
          AND period_label = $2
          AND held_usd + charged_usd + $3 <= ceiling_usd
      RETURNING spend_window_id`,
      [scope, periodLabel(scope), amountUsd],
    );

    // Zero rows is the refusal. There was no room, and nothing was taken.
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

/**
 * The call finished. Replace the hold with what it actually cost.
 *
 * WHY THIS DOES NOT REFUSE WHEN THE ACTUAL COST EXCEEDS THE HOLD
 *   The money is already spent - the provider has billed it. Refusing here
 *   would be refusing to write down a fact. If an actual regularly exceeds
 *   its worst case, the estimator is wrong and that is what needs fixing;
 *   the ledger's job is to record what happened, not to argue with it.
 */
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

    // greatest(0, ...) above is not defensive noise. ck_spend_window_held
    // refuses a negative held total, so a double-charge would otherwise throw
    // AFTER the provider has already been paid - turning a bookkeeping slip
    // into a failed request for work that succeeded.

    await client.query(
      `INSERT INTO spend_entry
         (spend_window_id, inspection_id, movement, amount_usd)
       VALUES ($1, $2, 'charge', $3)`,
      [hold.windowId, inspectionId ?? null, actualUsd],
    );
  });
}

/**
 * The call failed. Give the held money back.
 *
 * Never skip this on an error path. A hold that is never released is money
 * the budget believes is spent for ever, and the ceiling quietly falls every
 * time a provider times out.
 */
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

/** What is left in a scope right now. Advisory - holdSpend is the authority. */
export async function remainingUsd(scope: SpendScope): Promise<number> {
  if (!hasDatabase()) return ceilingFor(scope);
  await ensureWindow(scope);
  const rows = await query<{ available_usd: string }>(
    `SELECT available_usd
       FROM spend_position
      WHERE scope = $1 AND period_label = $2`,
    [scope, periodLabel(scope)],
  );
  return Number(rows[0]?.available_usd ?? 0);
}

/**
 * WHY remainingUsd IS ONLY ADVISORY
 *   Between reading it and acting on it, someone else may have taken the
 *   money. That gap is precisely the race this file exists to close, so no
 *   admission decision may be made from this number - it is for reporting.
 *
 *   holdSpend is the only function permitted to decide, because it is the
 *   only one where the check and the claim are the same statement.
 */
