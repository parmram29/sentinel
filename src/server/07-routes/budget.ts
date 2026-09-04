/**
 * ===========================================================================
 *  7.7  GET /api/budget - where the spend stands right now
 * ===========================================================================
 *
 *  WHY IT EXISTS
 *    An agent about to audit twenty files should be able to find out first
 *    whether there is money for twenty files. Discovering it on the eleventh,
 *    as a refusal, wastes the ten that succeeded and confuses the caller.
 *
 *  WHY IT IS SCOPED RATHER THAN PUBLIC
 *    It reports what this service costs to run and how much of that has been
 *    used. That is operational detail about spending, and a demo visitor has
 *    no business reading it.
 *
 *  WHY IT READS THE VIEW AND NOT THE TABLE
 *    spend_position (migration 120.3) defines "available" once, in one place.
 *    If this route did the arithmetic itself, then one day it and the governor
 *    would disagree about whether held money counts against the ceiling, and
 *    the report would say there was budget while the governor refused work.
 *
 *  EDIT THIS FILE WHEN
 *    - the shape of the budget response changes
 */
import type { Request, Response } from "express";
import { hasDatabase, query } from "../02-data/pool.js";
import { budgetRemaining, publicSpentUsd } from "../06-ai/budget.js";
import {
  MONTHLY_BUDGET_USD,
  PUBLIC_DAILY_BUDGET_USD,
} from "../01-config/limits.js";

interface WindowRow {
  scope: string;
  period_label: string;
  ceiling_usd: string;
  available_usd: string;
  consumed_pct: string;
}

export async function budgetRoute(_req: Request, res: Response) {
  // Without a database, report the in-memory counters rather than failing.
  // The numbers are less trustworthy - they reset on restart and are
  // per-process - but "no answer" is worse than "an answer with known limits",
  // and this endpoint is advisory.
  if (!hasDatabase()) {
    return res.json({
      windows: [
        {
          scope: "public_daily",
          period: new Date().toISOString().slice(0, 10),
          ceilingUsd: PUBLIC_DAILY_BUDGET_USD,
          availableUsd: Number(budgetRemaining().toFixed(6)),
          consumedPct: Number(
            ((publicSpentUsd() / PUBLIC_DAILY_BUDGET_USD) * 100).toFixed(2),
          ),
        },
      ],
      source: "memory",
      note:
        "In-memory counters: these reset when the server restarts and are not " +
        "shared between instances. Set DATABASE_URL for durable figures.",
    });
  }

  const rows = await query<WindowRow>(
    `SELECT scope, period_label, ceiling_usd, available_usd, consumed_pct
       FROM spend_position
      ORDER BY scope`,
  );

  res.json({
    windows: rows.map((r) => ({
      scope: r.scope,
      period: r.period_label,
      // numeric arrives as a STRING from pg, on purpose: JavaScript numbers
      // cannot represent every value numeric can, so the driver refuses to
      // lose precision silently. Converting here is the deliberate choice to
      // accept that loss at the edge, where the value is only being displayed.
      ceilingUsd: Number(r.ceiling_usd),
      availableUsd: Number(r.available_usd),
      consumedPct: Number(r.consumed_pct),
    })),
    source: "database",
    monthlyCeilingUsd: MONTHLY_BUDGET_USD,
  });
}
