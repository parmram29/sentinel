/**
 * ===========================================================================
 *  1.3  MODELS - names, regions, and what each one costs
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Resolves which model names are valid for the configured region, and holds
 *    the price table used to estimate and record spend.
 *
 *  WHY REGION MATTERS
 *    Alibaba Model Studio's US (Virginia) region requires "-us" suffixed model
 *    names; the unsuffixed names only resolve on the other endpoints. Deriving
 *    the suffix from the base URL means picking a region is ONE setting rather
 *    than three, and avoids a confusing "model not found".
 *
 *    This was a real bug: PUBLIC_MODEL and AUDIT_MODEL derived the suffix but
 *    the ladder did not, so on the US endpoint every operator audit asked for
 *    a name the region could not resolve - while the demo model, and the
 *    preflight that tests it, stayed correct. withRegion() now applies the
 *    same rule everywhere.
 *
 *  EDIT THIS FILE WHEN
 *    - a provider changes its prices (PRICING)
 *    - you add a model (add it to PRICING, or it prices at FALLBACK_RATE)
 */
import { AI_PROVIDER, envStr, providerFor } from "./env.js";
import type { ModelRate } from "../../lib/estimate.js";

// ---------------------------------------------------------------------------
// 1.3.1  Region, and the suffix it implies
// ---------------------------------------------------------------------------
/**
 * A FUNCTION, not a constant, and the reason is a bug this codebase has now
 * produced three times.
 *
 * As a module-level const, this froze the moment 01-config was first imported
 * - which is nearly the first thing that happens. An end-to-end test that
 * pointed QWEN_BASE_URL at a mock provider in its setup got a client aimed at
 * the REAL Alibaba endpoint, and failed with a 403 from a host it had never
 * meant to contact.
 *
 * The same shape as hasQwenKey (1.1) and the eager provider clients (6.4):
 * READ CONFIGURATION WHEN SOMEONE ASKS, NOT WHEN THE FILE LOADS. Import-time
 * work looks harmless in production, where nothing changes after startup, and
 * it is exactly what makes a module impossible to test.
 */
export function qwenBaseUrl(): string {
  return envStr(
    "QWEN_BASE_URL",
    "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
  );
}

function qwenSuffix(): string {
  return /dashscope-us\./.test(qwenBaseUrl()) ? "-us" : "";
}

/** Apply the region suffix to a Qwen model name that is missing it. */
export function withRegion(model: string): string {
  const suffix = qwenSuffix();
  const needsSuffix =
    providerFor(model) === "qwen" && suffix && !model.endsWith(suffix);
  return needsSuffix ? `${model}${suffix}` : model;
}

// ---------------------------------------------------------------------------
// 1.3.2  Default model per role
// ---------------------------------------------------------------------------
// Public visitors get a cheaper model - a demo needs to show the report format
// and the UI, not the deepest possible analysis.
const MODEL_DEFAULTS: Record<string, { public: string; operator: string }> = {
  anthropic: { public: "claude-haiku-4-5", operator: "claude-opus-4-6" },
  qwen: {
    public: withRegion("qwen-flash"),
    operator: withRegion("qwen-plus"),
  },
};

// An unrecognised AI_PROVIDER falls back to qwen's defaults rather than
// crashing here on `undefined.public`. That is not tolerance for a bad
// setting - validateEnvironment() (1.1) still refuses to start and names it.
// It is so the operator sees THAT message instead of a TypeError thrown from
// this line while the module was being imported. Same lesson as the lazy
// Supabase client (5.1): a module should not be able to kill the process just
// by being loaded.
const defaults = MODEL_DEFAULTS[AI_PROVIDER] ?? MODEL_DEFAULTS.qwen;

// envStr, not `?? default`: a BLANK PUBLIC_MODEL in .env is "" - defined, so
// ?? keeps it - and the server then asks the provider for a model named "".
// .env.example documents leaving these blank, so the documented usage was the
// way to break it. See the helper's own comment in 1.1.
export const PUBLIC_MODEL = envStr("PUBLIC_MODEL", defaults.public);
export const OPERATOR_MODEL = envStr("AUDIT_MODEL", defaults.operator);

// ---------------------------------------------------------------------------
// 1.3.3  Prices, in USD per million tokens
// ---------------------------------------------------------------------------
// Used to keep spend inside its budgets - it tracks closely enough to cap, but
// it is not billing. An unknown model prices at FALLBACK_RATE, which is
// deliberately HIGH: an untabulated model must never under-charge a budget.
export const PRICING: Record<string, ModelRate> = {
  // Anthropic
  "claude-haiku-4-5": { input: 1, output: 5 },
  "claude-opus-4-6": { input: 5, output: 25 },
  "claude-sonnet-4-6": { input: 3, output: 15 },
  // Qwen (Alibaba Model Studio), International (Singapore) endpoint rates.
  // The Beijing endpoint is cheaper still; these are the safe default.
  "qwen-flash": { input: 0.05, output: 0.4 },
  "qwen-plus": { input: 0.4, output: 1.2 },
  "qwen-max": { input: 2.0, output: 6.0 },
  // The US (Virginia) region's equivalents.
  "qwen-flash-us": { input: 0.05, output: 0.4 },
  "qwen-plus-us": { input: 0.4, output: 1.2 },
  "qwen-max-us": { input: 2.0, output: 6.0 },
};

export const FALLBACK_RATE: ModelRate = { input: 5, output: 25 };

/** The rate for a model, never undefined - unknown models price high. */
export function rateFor(model: string): ModelRate {
  return PRICING[model] ?? FALLBACK_RATE;
}
