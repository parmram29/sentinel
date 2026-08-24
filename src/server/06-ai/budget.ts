/**
 * ===========================================================================
 *  6.2  BUDGETS - spend tracking, and the governor that enforces the cap
 * ===========================================================================
 *
 *  TWO BUDGETS, TWO PURPOSES
 *    Daily   (PUBLIC_DAILY_BUDGET_USD)  caps what anonymous visitors can cost.
 *    Monthly (MONTHLY_BUDGET_USD)       caps everything, demo and operator
 *                                        alike - it is one API bill.
 *
 *  THE GOVERNOR
 *    The ladder (6.1) answers "which model suits this payload". It cannot
 *    answer "can I still afford that model in week three of the month", and
 *    that second question is the one that actually keeps a hard cap.
 *
 *    Policy, in order:
 *      1. Take the ladder's choice for this payload.
 *      2. If its WORST CASE does not fit the remaining budget, step DOWN the
 *         ladder - a cheaper model producing a report beats no report.
 *      3. If even the cheapest tier does not fit, refuse. Only here does work
 *         actually stop.
 *
 *  WORST-CASE ADMISSION - the property that makes the cap hold
 *    Admission is decided on the maximum a call COULD cost (full payload in,
 *    full-length report out), never on what it probably will. Being wrong low
 *    means overshooting a cap you promised to hold; being wrong high only
 *    means being slightly conservative.
 *
 *  THE HONEST MEASUREMENT
 *    Audits per $10 month on 50 KB files:  401 without the governor, 402 with.
 *    A 0% throughput gain. With two closely-priced Qwen tiers the downgrade
 *    only fires in the last fractions of a dollar. It is documented as
 *    INSURANCE, not an optimisation - it earns its keep when the price spread
 *    is wide (restore Opus and it stops one call eating a fifth of the month).
 *
 *  SCALE (5k users)
 *    Both counters live in THIS process's memory, so they are per-instance and
 *    reset on deploy - meaning N instances can spend N times the cap. Move to
 *    Redis (INCRBYFLOAT on a `spend:YYYY-MM` key) or a Postgres row updated in
 *    the same transaction as the audit record, keyed per tenant.
 *
 *  EDIT THIS FILE WHEN
 *    - you move spend tracking to a shared store
 *    - (to change the budgets themselves, edit 1.2)
 */
import { actualCost, estimateCost } from "../../lib/estimate.js";
import { rateFor } from "../01-config/models.js";
import {
  MONTHLY_BUDGET_USD,
  PUBLIC_DAILY_BUDGET_USD,
  PUBLIC_MAX_TOKENS,
} from "../01-config/limits.js";
import { MODEL_LADDER, selectModel } from "./ladder.js";

export interface TokenUsage {
  input_tokens?: number;
  output_tokens?: number;
}

// ---------------------------------------------------------------------------
// 6.2.1  Daily budget - anonymous demo traffic
// ---------------------------------------------------------------------------
const publicSpend = { day: "", usd: 0 };

/** Remaining daily budget. Rolls the day over as a side effect. */
export function budgetRemaining(): number {
  const today = new Date().toISOString().slice(0, 10);
  if (publicSpend.day !== today) {
    publicSpend.day = today;
    publicSpend.usd = 0;
  }
  return Math.max(0, PUBLIC_DAILY_BUDGET_USD - publicSpend.usd);
}

export const publicSpentUsd = () => publicSpend.usd;

/**
 * Worst case for one demo request: the whole payload in, plus a full-length
 * report out. Shares its arithmetic with the UI's preview (src/lib/estimate)
 * so the estimate a user is shown matches the limit enforced here.
 */
export function worstCaseCost(payloadChars: number, model: string): number {
  return estimateCost(payloadChars, PUBLIC_MAX_TOKENS, rateFor(model));
}

export function recordSpend(model: string, usage: TokenUsage | undefined) {
  const cost = actualCost(
    usage?.input_tokens ?? 0,
    usage?.output_tokens ?? 0,
    rateFor(model),
  );
  budgetRemaining(); // roll the day over before adding
  publicSpend.usd += cost;
  return cost;
}

// ---------------------------------------------------------------------------
// 6.2.2  Monthly budget - everything
// ---------------------------------------------------------------------------
const monthlySpend = { month: "", usd: 0 };

export function monthlyRemaining(): number {
  const month = new Date().toISOString().slice(0, 7); // YYYY-MM
  if (monthlySpend.month !== month) {
    monthlySpend.month = month;
    monthlySpend.usd = 0;
  }
  return Math.max(0, MONTHLY_BUDGET_USD - monthlySpend.usd);
}

export const monthlySpentUsd = () => monthlySpend.usd;

export function recordMonthlySpend(
  model: string,
  usage: TokenUsage | undefined,
) {
  const cost = actualCost(
    usage?.input_tokens ?? 0,
    usage?.output_tokens ?? 0,
    rateFor(model),
  );
  monthlyRemaining(); // roll the month over before adding
  monthlySpend.usd += cost;
  return cost;
}

// ---------------------------------------------------------------------------
// 6.2.3  The governor
// ---------------------------------------------------------------------------
export interface BudgetDecision {
  /** null means refuse - nothing on the ladder is affordable. */
  model: string | null;
  downgradedFrom?: string;
  worstCase: number;
  remaining: number;
}

/**
 * Choose the best model the remaining monthly budget can afford.
 *
 * Runs in O(k) over the k ladder tiers (k = 2 here), independent of payload
 * size - it is arithmetic on a token estimate, not a scan of the payload.
 */
export function governBudget(chars: number, maxTokens: number): BudgetDecision {
  const remaining = monthlyRemaining();
  const preferred = selectModel(chars);
  const startIndex = Math.max(MODEL_LADDER.indexOf(preferred), 0);

  // Step DOWN from the ladder's preference, never up.
  for (let i = startIndex; i >= 0; i--) {
    const model = MODEL_LADDER[i] ?? preferred;
    const worstCase = estimateCost(chars, maxTokens, rateFor(model));
    if (worstCase <= remaining) {
      return {
        model,
        downgradedFrom: model === preferred ? undefined : preferred,
        worstCase,
        remaining,
      };
    }
  }

  return {
    model: null,
    worstCase: estimateCost(chars, maxTokens, rateFor(MODEL_LADDER[0])),
    remaining,
  };
}
