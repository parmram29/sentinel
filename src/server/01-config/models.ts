
import { AI_PROVIDER, envStr, providerFor } from "./env.js";
import type { ModelRate } from "../../lib/estimate.js";





export function qwenBaseUrl(): string {
  return envStr(
    "QWEN_BASE_URL",
    "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
  );
}

function qwenSuffix(): string {
  return /dashscope-us\./.test(qwenBaseUrl()) ? "-us" : "";
}


export function withRegion(model: string): string {
  const suffix = qwenSuffix();

  
  
  
  
  
  
  
  
  
  
  
  
  
  const needsSuffix =
    model.startsWith("qwen") && suffix && !model.endsWith(suffix);
  return needsSuffix ? `${model}${suffix}` : model;
}






const MODEL_DEFAULTS: Record<string, { public: string; operator: string }> = {
  anthropic: { public: "claude-haiku-4-5", operator: "claude-opus-4-6" },
  qwen: {
    public: withRegion("qwen-flash"),
    operator: withRegion("qwen-plus"),
  },
};








const defaults = MODEL_DEFAULTS[AI_PROVIDER] ?? MODEL_DEFAULTS.qwen;





export const PUBLIC_MODEL = envStr("PUBLIC_MODEL", defaults.public);
export const OPERATOR_MODEL = envStr("AUDIT_MODEL", defaults.operator);


// A bring-your-own-key tenant's provider decides the model outright -
// there is no cost ladder to walk (06-ai/ladder.ts's MODEL_LADDER is
// filtered by the OPERATOR's own configured keys, which has nothing to
// do with which provider a tenant brought a key for, and the ladder's
// whole purpose - downgrading to protect the operator's budget - has no
// meaning when the tenant is paying). The "operator" tier default, not
// "public": a BYOK tenant is not an anonymous visitor.
export function defaultModelFor(provider: "anthropic" | "qwen"): string {
  return MODEL_DEFAULTS[provider].operator;
}







export const PRICING: Record<string, ModelRate> = {
  
  "claude-haiku-4-5": { input: 1, output: 5 },
  "claude-opus-4-6": { input: 5, output: 25 },
  "claude-sonnet-4-6": { input: 3, output: 15 },
  
  
  "qwen-flash": { input: 0.05, output: 0.4 },
  "qwen-plus": { input: 0.4, output: 1.2 },
  "qwen-max": { input: 2.0, output: 6.0 },
  
  "qwen-flash-us": { input: 0.05, output: 0.4 },
  "qwen-plus-us": { input: 0.4, output: 1.2 },
  "qwen-max-us": { input: 2.0, output: 6.0 },

  
  
  
  
  
  
  "deepseek-v4-pro": { input: 0.435, output: 0.87 },
  "deepseek-v4-flash": { input: 0.14, output: 0.28 },

  
  
  
  
  
  
  
  "qwen2.5-coder:1.5b": { input: 0, output: 0 },
  "qwen2.5-coder:7b": { input: 0, output: 0 },
  "qwen2.5-coder:3b": { input: 0, output: 0 },
  "qwen2.5-coder:14b": { input: 0, output: 0 },

  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  "deepseek-v4-pro-0813": { input: 0.87, output: 1.74 },
  "deepseek-v4-flash-0731": { input: 0.28, output: 0.56 },

  
  
  
  
  
};

export const FALLBACK_RATE: ModelRate = { input: 5, output: 25 };


export function rateFor(model: string): ModelRate {
  return PRICING[model] ?? FALLBACK_RATE;
}
