
import { actualCost, estimateCost } from "../../lib/estimate.js";
import { rateFor } from "../01-config/models.js";
import {
  MONTHLY_BUDGET_USD,
  PUBLIC_DAILY_BUDGET_USD,
  PUBLIC_MAX_TOKENS,
  TENANT_BYOK_CEILING_USD,
  TENANT_MONTHLY_BUDGET_USD,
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


export interface TenantBudget {
  tenantId: number;

  // Whose money this call spends. false (the default a caller should use
  // until Phase 4's key storage exists): the operator's key, so
  // service_monthly has to hold too. true: the tenant's own key -
  // service_monthly/public_daily are never touched, because it is not the
  // operator's money to ration.
  usesOwnKey: boolean;
}


async function releaseAll(holds: BudgetHold[]): Promise<void> {
  for (const hold of holds) await releaseSpend(hold);
}


export async function acquireBudget(
  chars: number,
  maxTokens: number,
  isPublic: boolean,
  tenant?: TenantBudget,
): Promise<AcquiredBudget | null> {
  const preferred = selectModel(chars);
  const startIndex = Math.max(MODEL_LADDER.indexOf(preferred), 0);

  for (let i = startIndex; i >= 0; i--) {
    const model = MODEL_LADDER[i] ?? preferred;
    const worstCase = estimateCost(chars, maxTokens, rateFor(model));
    const holds: BudgetHold[] = [];

    // A bring-your-own-key tenant spends nobody's money but their own:
    // skip the operator's ceilings entirely rather than holding against a
    // budget this call was never going to charge.
    if (!tenant?.usesOwnKey) {
      const monthly = await holdSpend("service_monthly", worstCase);
      if (!monthly) continue;
      holds.push(monthly);

      if (isPublic) {
        const daily = await holdSpend("public_daily", worstCase);
        if (!daily) {
          await releaseAll(holds);
          continue;
        }
        holds.push(daily);
      }
    }

    if (tenant) {
      // Per-tenant quota: a real cost-exposure ceiling, held ALONGSIDE
      // service_monthly above - both have to have room, or a tenant could
      // still exhaust the operator's whole month even with their own
      // slice untouched. Bring-your-own-key: this is the only hold that
      // happens at all, and it is a rate-limit guard, not a cost control.
      const tenantHold = await holdSpend("tenant_monthly", worstCase, {
        tenantId: tenant.tenantId,
        ceilingUsd: tenant.usesOwnKey
          ? TENANT_BYOK_CEILING_USD
          : TENANT_MONTHLY_BUDGET_USD,
      });
      if (!tenantHold) {
        await releaseAll(holds);
        continue;
      }
      holds.push(tenantHold);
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
