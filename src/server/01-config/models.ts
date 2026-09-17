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
 *  ===========================================================================
 *  HOW TO CHANGE WHICH MODEL RUNS - START HERE
 *  ===========================================================================
 *
 *  MOST CHANGES NEED NO CODE AT ALL. Edit .env and restart:
 *
 *      AI_PROVIDER=anthropic          which vendor is primary
 *      AUDIT_MODEL=claude-sonnet-4-6  what a logged-in operator gets
 *      PUBLIC_MODEL=claude-haiku-4-5  what an anonymous visitor gets
 *      MODEL_LADDER=...               see 6.1 for the escalation rule
 *
 *  Leave any of them BLANK to use the defaults in 1.3.2 below. Blank means
 *  absent here, deliberately: see envStr in 1.1 for the bug that taught us.
 *
 *  ACCURACY IS A PROPERTY OF WHICH MODEL YOU PICK HERE.
 *    AUDIT_MODEL is the single biggest lever on precision. On the 100-case
 *    corpus, qwen-flash (the cheapest tier) measured ~54% precision / ~87%
 *    recall - a raw model on a hard, half-clean corpus is about a coin flip,
 *    which is WHY Sentinel wraps it with deterministic detectors and the
 *    calibrated risk ranking rather than trusting it. A stronger AUDIT_MODEL
 *    (qwen-plus, qwen-max, or a Claude model) raises precision and stops the
 *    malformed-JSON fallbacks a small model produces. It costs more per audit,
 *    the trade the ladder (6.1) exists to manage.
 *
 *    After changing AUDIT_MODEL, RE-MEASURE - the number is not portable
 *    between models: `npm run evaluate -- --model`. The precision it prints is
 *    the honest new figure, and DETECTOR_EVIDENCE (src/lib/risk.ts) should be
 *    updated from it so the ranking uses what this model actually scores, not
 *    what the last one did.
 *
 *  ---------------------------------------------------------------------
 *  ADDING A MODEL THIS FILE HAS NEVER HEARD OF
 *  ---------------------------------------------------------------------
 *  Two steps, and only the second one is easy to forget:
 *
 *    1. Put its name in AUDIT_MODEL or PUBLIC_MODEL in .env.
 *
 *    2. ADD IT TO THE PRICING TABLE in 1.3.3. If you skip this it still
 *       runs, but it is priced at FALLBACK_RATE, which is deliberately the
 *       most expensive rate in the table. Your budget will then be consumed
 *       several times faster than the real cost, and audits will start being
 *       refused for a ceiling you have not actually reached.
 *
 *       That is the safe direction to be wrong in - an untabulated model
 *       must never UNDER-charge a budget - but it is still wrong, so add the
 *       real numbers. Prices are USD per MILLION tokens, from the vendor's
 *       own pricing page.
 *
 *  ---------------------------------------------------------------------
 *  SWITCHING TO A PROVIDER THIS CODE DOES NOT KNOW
 *  ---------------------------------------------------------------------
 *  Anything speaking the OpenAI wire format - Ollama, LM Studio, vLLM,
 *  OpenRouter, DeepSeek, Together - works through the existing Qwen path,
 *  because that path IS an OpenAI-compatible client. Point it somewhere else:
 *
 *      AI_PROVIDER=qwen
 *      QWEN_BASE_URL=http://localhost:11434/v1     Ollama on this machine
 *      QWEN_API_KEY=ollama                         any non-empty string
 *      AUDIT_MODEL=qwen2.5-coder:14b               whatever `ollama list` says
 *
 *  Then add that model to PRICING with input 0 and output 0 if it is running
 *  locally, since local inference costs no money and a budget that charges
 *  for it will refuse audits for no reason.
 *
 *  A provider that does NOT speak the OpenAI format (Gemini, Bedrock) needs
 *  a new client in 6.4 and a dispatch arm in 6.5. That is a real change, not
 *  a setting.
 *
 *  ---------------------------------------------------------------------
 *  WHY providerFor() DISPATCHES ON THE MODEL NAME, NOT ON AI_PROVIDER
 *  ---------------------------------------------------------------------
 *  Because the ladder (6.1) can escalate across vendors within one session,
 *  so a single global setting cannot answer "who serves THIS call".
 *
 *  The names in OPENAI_COMPATIBLE_PREFIXES (1.1) go to the OpenAI-compatible
 *  client - today "qwen" and "deepseek" - and everything else goes to
 *  Anthropic. If you point QWEN_BASE_URL at Ollama and your model is not
 *  called one of those, ADD ITS PREFIX TO THAT LIST. Renaming the model to
 *  start with "qwen" also works and is worse: it makes every log line and
 *  every stored finding claim a vendor that did not serve it.
 *
 *  EDIT THIS FILE WHEN
 *    - a provider changes its prices (PRICING, 1.3.3)
 *    - you add a model (add it to PRICING, or it prices at FALLBACK_RATE)
 *    - you change what a role gets by default (MODEL_DEFAULTS, 1.3.2)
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

  // ONLY qwen-* NAMES TAKE THE SUFFIX, and this is narrower than
  // providerFor() on purpose.
  //
  //   "-us" is an Alibaba naming convention for THEIR OWN Qwen models. Other
  //   models served from the same endpoint - DeepSeek among them - are not
  //   named that way, so applying the rule by provider rather than by name
  //   would turn a working "deepseek-v3" into a "deepseek-v3-us" that
  //   resolves nowhere.
  //
  //   providerFor() answers "who serves this". That is a different question
  //   from "is this name spelled the way Alibaba spells its own models", and
  //   conflating them is how the suffix bug in the header happened the first
  //   three times.
  const needsSuffix =
    model.startsWith("qwen") && suffix && !model.endsWith(suffix);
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

  // -------------------------------------------------------------------
  // DeepSeek, served from the same Model Studio endpoint as Qwen.
  // -------------------------------------------------------------------
  // Alibaba Model Studio, International deployment. These are ALIBABA'S
  // RESALE RATES, not DeepSeek's own API rates - the two differ, and billing
  // here comes from Alibaba.
  "deepseek-v4-pro": { input: 0.435, output: 0.87 },
  "deepseek-v4-flash": { input: 0.14, output: 0.28 },

  // -------------------------------------------------------------------
  // Local models served by Ollama / LM Studio / llama.cpp. Priced at ZERO
  // because local inference costs no money - the electricity is real but it
  // is not a per-token API charge, and the budget governor meters API spend.
  // The provider is still the OpenAI-compatible client (a qwen-prefixed name,
  // 1.1), pointed at a local base URL. Add the exact `ollama list` name here.
  // -------------------------------------------------------------------
  "qwen2.5-coder:1.5b": { input: 0, output: 0 },
  "qwen2.5-coder:7b": { input: 0, output: 0 },
  "qwen2.5-coder:3b": { input: 0, output: 0 },
  "qwen2.5-coder:14b": { input: 0, output: 0 },

  // THE DATED SNAPSHOTS ARE PRICED AT DOUBLE, ON PURPOSE.
  //
  //   Model Studio moved these to peak/off-peak pricing on 2026-08-17, and
  //   the peak rate could not be confirmed from a first-party page. Where a
  //   published peak/off-peak pair was visible for these models elsewhere,
  //   peak was twice off-peak, so double the base rate is the assumption.
  //
  //   IT ERRS HIGH DELIBERATELY. The invariant for this table is that it must
  //   never UNDER-charge: under-charging spends real money past a ceiling
  //   that was promised, while over-charging only refuses audits early, which
  //   is visible and recoverable. Guessing low here would break the one
  //   promise the budget makes.
  //
  //   CONFIRM THESE IN YOUR OWN CONSOLE and correct them. Billing is per
  //   account and per region, and a rate read off somebody else's page is
  //   evidence, not proof.
  "deepseek-v4-pro-0813": { input: 0.87, output: 1.74 },
  "deepseek-v4-flash-0731": { input: 0.28, output: 0.56 },

  // deepseek-v3.2 IS DELIBERATELY ABSENT. The account can call it, but no
  // rate for it was confirmed, and an invented number here is worse than no
  // number: the fallback over-charges visibly and the banner says so, while
  // a made-up rate is silently wrong in whichever direction it happens to
  // be. Add it when you have read the figure, not before.
};

export const FALLBACK_RATE: ModelRate = { input: 5, output: 25 };

/** The rate for a model, never undefined - unknown models price high. */
export function rateFor(model: string): ModelRate {
  return PRICING[model] ?? FALLBACK_RATE;
}
