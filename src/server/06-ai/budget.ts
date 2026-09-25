
import { actualCost, estimateCost } from "../../lib/estimate.js";
import { rateFor } from "../01-config/models.js";
import {
  MONTHLY_BUDGET_USD,
  PUBLIC_DAILY_BUDGET_USD,
  PUBLIC_MAX_TOKENS,
} from "../01-config/limits.js";
import { MODEL_LADDER, selectModel } from "./ladder.js";
import {
  chargeSpend,
  holdSpend,
  releaseSpend,
  type BudgetHold,
} from "./budget-store.js";

export interface TokenUsage {
  input_tokens?: number;
  output_tokens?: number;
}




const publicSpend = { day: "", usd: 0 };


export function budgetRemaining(): number {
  const today = new Date().toISOString().slice(0, 10);
  if (publicSpend.day !== today) {
    publicSpend.day = today;
    publicSpend.usd = 0;
  }
  return Math.max(0, PUBLIC_DAILY_BUDGET_USD - publicSpend.usd);
}

export const publicSpentUsd = () => publicSpend.usd;


export function worstCaseCost(payloadChars: number, model: string): number {
  return estimateCost(payloadChars, PUBLIC_MAX_TOKENS, rateFor(model));
}

export function recordSpend(model: string, usage: TokenUsage | undefined) {
  const cost = actualCost(
    usage?.input_tokens ?? 0,
    usage?.output_tokens ?? 0,
    rateFor(model),
  );
  budgetRemaining(); 
  publicSpend.usd += cost;
  return cost;
}




const monthlySpend = { month: "", usd: 0 };

export function monthlyRemaining(): number {
  const month = new Date().toISOString().slice(0, 7); 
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
  monthlyRemaining(); 
  monthlySpend.usd += cost;
  return cost;
}




export interface BudgetDecision {
  
  model: string | null;
  downgradedFrom?: string;
  worstCase: number;
  remaining: number;
}


export function governBudget(chars: number, maxTokens: number): BudgetDecision {
  const remaining = monthlyRemaining();
  const preferred = selectModel(chars);
  const startIndex = Math.max(MODEL_LADDER.indexOf(preferred), 0);

  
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






export interface AcquiredBudget {
  model: string;
  downgradedFrom?: string;
  worstCase: number;
  holds: BudgetHold[];
}


export async function acquireBudget(
  chars: number,
  maxTokens: number,
  isPublic: boolean,
): Promise<AcquiredBudget | null> {
  const preferred = selectModel(chars);
  const startIndex = Math.max(MODEL_LADDER.indexOf(preferred), 0);

  for (let i = startIndex; i >= 0; i--) {
    const model = MODEL_LADDER[i] ?? preferred;
    const worstCase = estimateCost(chars, maxTokens, rateFor(model));
    const holds: BudgetHold[] = [];

    const monthly = await holdSpend("service_monthly", worstCase);
    if (!monthly) continue; 
    holds.push(monthly);

    if (isPublic) {
      const daily = await holdSpend("public_daily", worstCase);
      if (!daily) {
        
        await releaseSpend(monthly);
        continue;
      }
      holds.push(daily);
    }

    return {
      model,
      downgradedFrom: model === preferred ? undefined : preferred,
      worstCase,
      holds,
    };
  }

  return null; 
}


export async function settleBudget(
  acquired: AcquiredBudget,
  model: string,
  usage: TokenUsage | undefined,
  inspectionId?: number,
): Promise<number> {
  const actual = actualCost(
    usage?.input_tokens ?? 0,
    usage?.output_tokens ?? 0,
    rateFor(model),
  );
  for (const hold of acquired.holds) {
    await chargeSpend(hold, actual, inspectionId);
  }
  return actual;
}


export async function abandonBudget(acquired: AcquiredBudget): Promise<void> {
  for (const hold of acquired.holds) {
    await releaseSpend(hold);
  }
}
