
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
      
      
      
      
      ceilingUsd: Number(r.ceiling_usd),
      availableUsd: Number(r.available_usd),
      consumedPct: Number(r.consumed_pct),
    })),
    source: "database",
    monthlyCeilingUsd: MONTHLY_BUDGET_USD,
  });
}
