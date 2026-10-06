
import type { Request, Response } from "express";
import { hasDatabase } from "../02-data/pool.js";
import { inspectionHistory, ledgerStageHealth } from "../02-data/inspection.js";
import { recentGuardEvents } from "../02-data/guard-event.js";
import {
  budgetRemaining,
  publicSpentUsd,
  monthlyRemaining,
  monthlySpentUsd,
} from "../06-ai/budget.js";
import { PUBLIC_DAILY_BUDGET_USD, MONTHLY_BUDGET_USD } from "../01-config/limits.js";
import { circuitState } from "../03-security/circuit.js";
import { blockedCount } from "../03-security/reputation.js";

const RECENT_INSPECTIONS = 10;
const RECENT_EVENTS = 20;
const LEDGER_WINDOW_DAYS = 7;

// The single page an operator actually wants: is the pipeline running
// (ledger health), is it affordable (budget), has anyone been doing
// anything worth a second look (security events) - without SSHing in and
// grepping logs or the database by hand to find out.
export async function adminOverviewRoute(req: Request, res: Response) {
  const budget = {
    dailyRemainingUsd: budgetRemaining(),
    dailyTotalUsd: PUBLIC_DAILY_BUDGET_USD,
    dailySpentUsd: publicSpentUsd(),
    monthlyRemainingUsd: monthlyRemaining(),
    monthlyTotalUsd: MONTHLY_BUDGET_USD,
    monthlySpentUsd: monthlySpentUsd(),
  };

  if (!hasDatabase()) {
    return res.json({
      available: false,
      note: "The admin overview reads inspection and event history from Postgres. Set DATABASE_URL to see them here.",
      budget,
      inspections: [],
      ledger: [],
      events: [],
      circuitState: circuitState(),
      blockedIPs: await blockedCount(),
    });
  }

  const [inspections, ledger, events, blocked] = await Promise.all([
    inspectionHistory(null, RECENT_INSPECTIONS, 0),
    ledgerStageHealth(LEDGER_WINDOW_DAYS),
    recentGuardEvents(RECENT_EVENTS),
    blockedCount(),
  ]);

  res.json({
    available: true,
    budget,
    inspections: inspections.items,
    ledger,
    ledgerWindowDays: LEDGER_WINDOW_DAYS,
    events,
    circuitState: circuitState(),
    blockedIPs: blocked,
  });
}
