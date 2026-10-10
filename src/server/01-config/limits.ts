
import { envNum, envStr } from "./env.js";







export const PUBLIC_DEMO = envStr("PUBLIC_DEMO", "false") === "true";




export const PUBLIC_DAILY_BUDGET_USD = envNum("PUBLIC_DAILY_BUDGET_USD", 1.0);




export const PUBLIC_MAX_PAYLOAD = envNum("PUBLIC_MAX_PAYLOAD", 50_000);







export const MAX_PAYLOAD = envNum("MAX_PAYLOAD", 5_000_000);












export const JSON_BODY_LIMIT_BYTES = envNum(
  "JSON_BODY_LIMIT_BYTES",
  MAX_PAYLOAD * 2 + 1_000_000,
);




export const PUBLIC_MAX_TOKENS = envNum("PUBLIC_MAX_TOKENS", 4_000);




export const MAX_TOKENS = envNum("AUDIT_MAX_TOKENS", 16_000);







export const AUDIT_RUN_BUDGET_USD = envNum("AUDIT_RUN_BUDGET_USD", 1.0);




export const MONTHLY_BUDGET_USD = envNum("MONTHLY_BUDGET_USD", 10);




// A per-tenant-quota tenant's own slice of the operator's budget - held
// ALONGSIDE MONTHLY_BUDGET_USD, not instead of it (06-ai/budget.ts).
export const TENANT_MONTHLY_BUDGET_USD = envNum("TENANT_MONTHLY_BUDGET_USD", 2.0);


// A bring-your-own-key tenant's ceiling is not the operator's money, so
// this is a rate-limit / abuse guard, not a cost control - deliberately
// looser than TENANT_MONTHLY_BUDGET_USD.
export const TENANT_BYOK_CEILING_USD = envNum("TENANT_BYOK_CEILING_USD", 50.0);




export const RATE_LIMITS = {
  
  
  
  
  
  
  audit: [envNum("AUDIT_RATE_MAX", 10), envNum("AUDIT_RATE_WINDOW_MS", 60_000)] as const,
  execute: [20, 60_000] as const,
  webhook: [30, 60_000] as const,
};
