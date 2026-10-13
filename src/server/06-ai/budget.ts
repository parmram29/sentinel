
import { actualCost, estimateCost } from "../../lib/estimate.js";
import { defaultModelFor, rateFor } from "../01-config/models.js";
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


// A discriminated union, not one shape with an optional provider: a
// bring-your-own-key call MUST name which provider the key belongs to
// (acquireBudget needs it to pick the model - see below), and a
// per-tenant-quota call must not, since the operator's own AI_PROVIDER
// decides that instead. Making provider only exist on the true branch
// means a caller cannot forget it and cannot supply a meaningless one.
export type TenantBudget =
  | { tenantId: number; usesOwnKey: false }
  | { tenantId: number; usesOwnKey: true; provider: "anthropic" | "qwen" };


async function releaseAll(holds: BudgetHold[]): Promise<void> {
  for (const hold of holds) await releaseSpend(hold);
}


export async function acquireBudget(
  chars: number,
  maxTokens: number,
  isPublic: boolean,
  tenant?: TenantBudget,
): Promise<AcquiredBudget | null> {
  // Bring-your-own-key picks its model from the tenant's own provider,
  // not from MODEL_LADDER (filtered by the OPERATOR's configured keys,
  // which say nothing about which provider a tenant brought a key for)
  // and not through the downgrade loop below (which exists to protect
  // the OPERATOR's budget by trying something cheaper - meaningless when
  // the tenant is paying). One model, one attempt: refuse outright
  // rather than silently substituting a model the tenant did not choose.
  if (tenant?.usesOwnKey) {
    const model = defaultModelFor(tenant.provider);
    const worstCase = estimateCost(chars, maxTokens, rateFor(model));
    const tenantHold = await holdSpend("tenant_monthly", worstCase, {
      tenantId: tenant.tenantId,
      ceilingUsd: TENANT_BYOK_CEILING_USD,
    });
    if (!tenantHold) return null;
    return { model, worstCase, holds: [tenantHold] };
  }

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
        await releaseAll(holds);
        continue;
      }
      holds.push(daily);
    }

    if (tenant) {
      // Per-tenant quota: a real cost-exposure ceiling, held ALONGSIDE
      // service_monthly above - both have to have room, or a tenant
      // could still exhaust the operator's whole month even with their
      // own slice untouched.
      const tenantHold = await holdSpend("tenant_monthly", worstCase, {
        tenantId: tenant.tenantId,
        ceilingUsd: TENANT_MONTHLY_BUDGET_USD,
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
