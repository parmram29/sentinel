import "dotenv/config";
import express, { Request, Response, NextFunction } from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import { execFile } from "child_process";
import { promisify } from "util";
import crypto from "crypto";
import dns from "dns/promises";
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";
import { createClient } from "@supabase/supabase-js";
import { SYSTEM_INSTRUCTION, AUDIT_RESPONSE_SCHEMA } from "./src/constants.js";
import { actualCost, estimateCost } from "./src/lib/estimate.js";

const execFileAsync = promisify(execFile);

// ============================================================
// AI PROVIDER — Anthropic (Claude) or Qwen (Alibaba Model Studio)
// ============================================================
// The audit is one structured-output call, so the provider is swappable. Qwen
// is reached through its OpenAI-compatible endpoint, which supports the forced
// function call the audit relies on. Which key is required depends on this.
const AI_PROVIDER = (process.env.AI_PROVIDER ?? "qwen").toLowerCase();
if (!["anthropic", "qwen"].includes(AI_PROVIDER)) {
  console.error(
    `[Sentinel] FATAL: AI_PROVIDER must be "anthropic" or "qwen", got "${AI_PROVIDER}".`,
  );
  process.exit(1);
}

/** Which provider serves a model, inferred from its name. */
function providerFor(model: string): "qwen" | "anthropic" {
  return model.startsWith("qwen") ? "qwen" : "anthropic";
}

// ============================================================
// ENVIRONMENT VALIDATION — fail fast with a clear message
// ============================================================
// The model ladder can span both providers, so what is actually required is
// one usable key. Tiers whose provider has no key are dropped from the ladder
// rather than failing at request time.
const hasQwenKey = Boolean(process.env.QWEN_API_KEY);
const hasAnthropicKey = Boolean(process.env.ANTHROPIC_API_KEY);

const missingEnv = ["SUPABASE_URL", "SUPABASE_SERVICE_ROLE_KEY"].filter(
  (k) => !process.env[k],
);
if (missingEnv.length > 0) {
  console.error(
    `[Sentinel] FATAL: missing required environment variable(s): ${missingEnv.join(", ")}.\n` +
      `Copy .env.example to .env and fill these in before starting.`,
  );
  process.exit(1);
}
if (!hasQwenKey && !hasAnthropicKey) {
  console.error(
    `[Sentinel] FATAL: no AI provider key set. Provide QWEN_API_KEY or ANTHROPIC_API_KEY in .env.`,
  );
  process.exit(1);
}

// ============================================================
// SUPABASE ADMIN CLIENT — JWT verification
// ============================================================
const supabaseAdmin = createClient(
  process.env.SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
);

// ============================================================
// SIEM — STRUCTURED SECURITY EVENT LOGGER
// ============================================================
type Severity = "INFO" | "WARN" | "HIGH" | "CRITICAL";

interface SecurityEvent {
  ts: string;
  severity: Severity;
  event: string;
  ip: string;
  rid: string;
  details?: Record<string, unknown>;
}

// SCALE (5k users): an in-memory ring buffer is a single-instance debug aid,
// not an audit trail — it is lost on restart and invisible to other instances.
// Ship to a real sink (Loki, CloudWatch, Datadog) and keep this only as a
// local tail. See docs/COST-MODEL.md.
const eventLog: SecurityEvent[] = [];
const MAX_LOG = 5_000;

function siem(
  severity: Severity,
  event: string,
  ip: string,
  rid: string,
  details?: Record<string, unknown>,
) {
  const entry: SecurityEvent = {
    ts: new Date().toISOString(),
    severity,
    event,
    ip,
    rid,
    details,
  };
  if (eventLog.length >= MAX_LOG) eventLog.shift();
  eventLog.push(entry);
  const icon =
    severity === "CRITICAL"
      ? "🚨"
      : severity === "HIGH"
        ? "⚠️"
        : severity === "WARN"
          ? "⚡"
          : "ℹ️";
  console.log(`${icon} [SIEM] ${JSON.stringify(entry)}`);
}

// ============================================================
// IP REPUTATION ENGINE
// ============================================================
// SCALE (5k users): these live in this process's memory, so blocks and strikes
// are per-instance and vanish on restart. Behind a load balancer an attacker
// blocked on one instance is unblocked on the next. Move to Redis with TTLs
// (SETEX per IP) so every instance shares one view. See docs/COST-MODEL.md.
const blockedIPs = new Map<string, { reason: string; at: number }>();
const strikeMap = new Map<string, number>();
const STRIKE_LIMIT = 3;
const BLOCK_TTL = 60 * 60 * 1_000;

function blockIP(ip: string, reason: string, rid: string) {
  blockedIPs.set(ip, { reason, at: Date.now() });
  strikeMap.delete(ip);
  siem("CRITICAL", "IP_BLOCKED", ip, rid, { reason });
}

function strike(ip: string, reason: string, rid: string) {
  const n = (strikeMap.get(ip) ?? 0) + 1;
  strikeMap.set(ip, n);
  siem("HIGH", "STRIKE", ip, rid, {
    reason,
    strikes: n,
    threshold: STRIKE_LIMIT,
  });
  if (n >= STRIKE_LIMIT)
    blockIP(ip, `Auto-blocked: ${reason} (${n} strikes)`, rid);
}

function isBlocked(ip: string): boolean {
  const b = blockedIPs.get(ip);
  if (!b) return false;
  if (Date.now() - b.at > BLOCK_TTL) {
    blockedIPs.delete(ip);
    return false;
  }
  return true;
}

// ============================================================
// CROWDSEC — Crowd-sourced IP threat intelligence
// ============================================================
const crowdSecCache = new Map<string, { blocked: boolean; at: number }>();
const CROWDSEC_CACHE_TTL = 60 * 60 * 1_000;

async function crowdSecCheck(ip: string, rid: string): Promise<boolean> {
  const cached = crowdSecCache.get(ip);
  if (cached && Date.now() - cached.at < CROWDSEC_CACHE_TTL)
    return cached.blocked;

  const apiKey = process.env.CROWDSEC_API_KEY;
  if (!apiKey) return false;

  try {
    const res = await fetch(`https://cti.api.crowdsec.net/v2/smoke/${ip}`, {
      headers: { "X-Api-Key": apiKey, "User-Agent": "Sentinel-Lite/2.0" },
    });
    if (!res.ok) {
      siem("WARN", "CROWDSEC_UNAVAILABLE", ip, rid, { status: res.status });
      return false;
    }
    const data = await res.json();
    const blocked =
      data.reputation === "malicious" || data.reputation === "suspicious";
    crowdSecCache.set(ip, { blocked, at: Date.now() });
    if (blocked)
      siem("HIGH", "CROWDSEC_BLOCK", ip, rid, {
        reputation: data.reputation,
        scores: data.scores,
      });
    return blocked;
  } catch (err: any) {
    // Fails open by design (a threat-intel outage must not take the app down),
    // but never silently — an unlogged disabled control is an invisible one.
    siem("WARN", "CROWDSEC_UNAVAILABLE", ip, rid, { error: err?.message });
    return false;
  }
}

// ============================================================
// SSRF GUARD
// ============================================================
// Matching the hostname string alone is not enough: an attacker can encode the
// address (http://2130706433/ is 127.0.0.1) or simply point a public DNS name
// at an internal one. The address has to be resolved and every answer checked.
function isPrivateAddress(addr: string): boolean {
  const ip = addr.replace(/^::ffff:/, "");

  if (ip.includes(":")) {
    const v6 = ip.toLowerCase();
    return (
      v6 === "::1" || // loopback
      v6 === "::" || // unspecified
      /^f[cd]/.test(v6) || // unique local fc00::/7
      /^fe[89ab]/.test(v6) // link-local fe80::/10
    );
  }

  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n > 255))
    return true; // unparseable — refuse rather than guess
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 127 || // loopback
    a === 10 || // private
    (a === 172 && b >= 16 && b <= 31) || // private
    (a === 192 && b === 168) || // private
    (a === 169 && b === 254) || // link-local, incl. cloud metadata 169.254.169.254
    (a === 100 && b >= 64 && b <= 127) || // carrier-grade NAT
    a >= 224 // multicast / reserved
  );
}

async function assertPublicUrl(raw: string): Promise<URL> {
  const parsed = new URL(raw);
  if (!["http:", "https:"].includes(parsed.protocol))
    throw new Error("Only http/https URLs allowed.");

  const { address } = await dns.lookup(parsed.hostname);
  if (isPrivateAddress(address))
    throw new Error("Private/internal URLs are not allowed.");

  return parsed;
}

// fetch follows redirects itself, so a public URL can still land on an internal
// one. Each hop is followed manually and revalidated before it is requested.
async function safeFetch(
  rawUrl: string,
  init: RequestInit,
  maxHops = 3,
): Promise<globalThis.Response> {
  let current = rawUrl;
  for (let hop = 0; hop <= maxHops; hop++) {
    await assertPublicUrl(current);
    const res = await fetch(current, { ...init, redirect: "manual" });
    if (res.status < 300 || res.status >= 400) return res;

    const location = res.headers.get("location");
    if (!location) return res;
    current = new URL(location, current).toString();
  }
  throw new Error("Too many redirects.");
}

// ============================================================
// CONSTANT-TIME STRING COMPARE
// ============================================================
// crypto.timingSafeEqual throws when the two buffers differ in length, so a
// bare try/catch around it leaks length via the fast path. Hashing both sides
// first gives equal-length digests, keeping the comparison constant-time.
function timingSafeCompare(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a).digest();
  const hb = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// ============================================================
// REQUEST ID MIDDLEWARE
// ============================================================
function attachRequestId(req: Request, res: Response, next: NextFunction) {
  const rid = crypto.randomUUID();
  (req as any).rid = rid;
  res.setHeader("X-Request-Id", rid);
  next();
}

function getRid(req: Request): string {
  return (req as any).rid ?? "no-rid";
}
function getIP(req: Request): string {
  return (req.ip ?? req.socket.remoteAddress ?? "unknown").replace(
    /^::ffff:/,
    "",
  );
}

// ============================================================
// IP GUARD — with CrowdSec integration
// ============================================================
async function ipGuard(req: Request, res: Response, next: NextFunction) {
  const ip = getIP(req);
  const rid = getRid(req);
  if (isBlocked(ip)) {
    siem("WARN", "BLOCKED_IP_HIT", ip, rid, {
      path: req.path,
      method: req.method,
    });
    return res.status(403).json({ error: "Access denied." });
  }
  const crowdBlocked = await crowdSecCheck(ip, rid);
  if (crowdBlocked) {
    blockIP(ip, "CrowdSec: malicious/suspicious reputation", rid);
    return res.status(403).json({ error: "Access denied." });
  }
  next();
}

// ============================================================
// SCANNER USER-AGENT FILTER
// ============================================================
const SCANNER_UA =
  /sqlmap|nikto|nmap|masscan|dirsearch|gobuster|wfuzz|burpsuite|zgrab|nuclei|python-requests\/2\.[01]/i;

function uaGuard(req: Request, res: Response, next: NextFunction) {
  const ua = req.headers["user-agent"] ?? "";
  if (SCANNER_UA.test(ua)) {
    const ip = getIP(req);
    blockIP(ip, `Scanner UA: ${ua.slice(0, 80)}`, getRid(req));
    return res.status(403).json({ error: "Access denied." });
  }
  next();
}

// ============================================================
// RATE LIMITER
// ============================================================
// SCALE (5k users): per-instance counters mean the effective limit multiplies
// by instance count — 10/min across 4 instances is 40/min. Use a shared store
// (Redis INCR + EXPIRE) or an edge rate limiter. See docs/COST-MODEL.md.
const rateLimitStore = new Map<string, { count: number; resetAt: number }>();

function rateLimit(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = getIP(req);
    const now = Date.now();
    const record = rateLimitStore.get(ip);
    if (!record || now > record.resetAt) {
      rateLimitStore.set(ip, { count: 1, resetAt: now + windowMs });
      return next();
    }
    if (record.count >= maxRequests) {
      strike(ip, "RateLimit exceeded", getRid(req));
      res.setHeader(
        "Retry-After",
        Math.ceil((record.resetAt - now) / 1000).toString(),
      );
      return res
        .status(429)
        .json({ error: "Rate limit exceeded. Please wait before retrying." });
    }
    record.count++;
    next();
  };
}

// ============================================================
// SUPABASE JWT VERIFICATION
// ============================================================
// Supabase signup is open by default, so a valid token only proves "someone
// registered" — not that they are permitted here. ALLOWED_OPERATORS is the
// authorization boundary for privileged routes; leaving it unset denies
// everyone rather than silently granting access to any registered account.
const ALLOWED_OPERATORS = new Set(
  (process.env.ALLOWED_OPERATORS ?? "")
    .split(",")
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean),
);

// ============================================================
// PUBLIC DEMO MODE
// ============================================================
// Reading a payload and returning findings is safe to expose; running commands
// on the host is not. Those are separate capabilities and get separate gates:
// analysis routes open up under PUBLIC_DEMO, /api/execute never does.
//
// Anonymous analysis spends real money on every request, so public traffic is
// bounded by an actual dollar budget rather than a request count: cost per
// audit varies with payload size, so "N requests" is not a spend limit.
// Spend is measured from the token usage the API reports, not estimated.
const PUBLIC_DEMO = process.env.PUBLIC_DEMO === "true";
const PUBLIC_DAILY_BUDGET_USD = Number(
  process.env.PUBLIC_DAILY_BUDGET_USD ?? 1.0,
);
const PUBLIC_MAX_PAYLOAD = Number(process.env.PUBLIC_MAX_PAYLOAD ?? 50_000);
const PUBLIC_MAX_TOKENS = Number(process.env.PUBLIC_MAX_TOKENS ?? 4_000);
const MAX_PAYLOAD = 500_000;

// Ceiling on what one "audit all" run may cost. Auditing a folder is one call
// per file, so a careless batch is the easiest way to spend real money here —
// the run stops before crossing this rather than after.
const AUDIT_RUN_BUDGET_USD = Number(process.env.AUDIT_RUN_BUDGET_USD ?? 1.0);
// Output ceiling for an operator's audit. A large payload with many findings
// can genuinely need a long report, and the providers differ a lot in what
// they allow — Qwen's models accept roughly 64k output tokens against a ~1M
// context, well above this default. Configurable so a big audit can be given
// the room it needs without editing code.
const MAX_TOKENS = Number(process.env.AUDIT_MAX_TOKENS ?? 16_000);

// Public visitors get a cheaper model — a demo needs to show the report
// format and the UI, not the deepest possible analysis. The operator's own
// requests use the stronger model. Defaults follow the active provider.
//
// Model Studio's US (Virginia) region requires "-us" suffixed model names to
// keep inference in the US; the unsuffixed names only resolve on the other
// endpoints. Deriving the suffix from the base URL means picking a region is
// one setting, not three, and avoids a confusing "model not found".
const QWEN_BASE_URL =
  process.env.QWEN_BASE_URL ??
  "https://dashscope-intl.aliyuncs.com/compatible-mode/v1";
const qwenSuffix = /dashscope-us\./.test(QWEN_BASE_URL) ? "-us" : "";

const MODEL_DEFAULTS: Record<string, { public: string; operator: string }> = {
  anthropic: { public: "claude-haiku-4-5", operator: "claude-opus-4-6" },
  qwen: {
    public: `qwen-flash${qwenSuffix}`,
    operator: `qwen-plus${qwenSuffix}`,
  },
};
const modelDefaults = MODEL_DEFAULTS[AI_PROVIDER];
const PUBLIC_MODEL = process.env.PUBLIC_MODEL ?? modelDefaults.public;
const OPERATOR_MODEL = process.env.AUDIT_MODEL ?? modelDefaults.operator;

// ============================================================
// MODEL LADDER — cheapest model that suits the payload
// ============================================================
// Cost scales with input, but capability requirements do not scale with it
// linearly: a 2 KB file and a 20 KB file are both "small" next to a 200 KB
// one. Tiers are therefore spaced by orders of magnitude, so each step up
// covers a payload ten times larger and the expensive model is reached only
// by inputs that genuinely warrant it.
//
//   tier = floor(log10(chars / base))     clamped to the ladder
//
// With the default 2,000-character base:
//   under 20 KB   -> tier 0   qwen-flash
//   over 20 KB    -> tier 1   qwen-plus
//
// The ladder is Qwen-only by default. A Claude tier is one call away in cost
// terms — Opus is ~100x flash's input rate and ~60x its output rate, so a
// single large file on Opus costs more than auditing a whole repo on Qwen.
// Add it back through MODEL_LADDER if a payload genuinely warrants it.
const MODEL_LADDER = (process.env.MODEL_LADDER ?? "qwen-flash,qwen-plus")
  .split(",")
  .map((m) => m.trim())
  .filter(Boolean)
  // PUBLIC_MODEL and AUDIT_MODEL derive the region suffix from QWEN_BASE_URL,
  // but the ladder is a plain list and used to skip that. On the US endpoint
  // that made every operator audit ask for a model name the region does not
  // resolve, while the demo model — and `npm run doctor`, which tests it —
  // stayed correct. Apply the same rule to every Qwen tier.
  .map((m) =>
    providerFor(m) === "qwen" && qwenSuffix && !m.endsWith(qwenSuffix)
      ? `${m}${qwenSuffix}`
      : m,
  )
  // A tier whose provider has no key would fail every request that reached it.
  .filter((m) => (providerFor(m) === "qwen" ? hasQwenKey : hasAnthropicKey));

const LADDER_BASE_CHARS = Number(process.env.LADDER_BASE_CHARS ?? 2000);

/**
 * The cheapest ladder tier suited to a payload of this size.
 * Falls back to the configured operator model if the ladder is empty.
 */
function selectModel(chars: number): string {
  if (MODEL_LADDER.length === 0) return OPERATOR_MODEL;
  const step = Math.floor(
    Math.log10(Math.max(chars, 1) / Math.max(LADDER_BASE_CHARS, 1)),
  );
  const index = Math.min(Math.max(step, 0), MODEL_LADDER.length - 1);
  return MODEL_LADDER[index];
}

/** Ladder thresholds, for display: the payload size at which each tier starts. */
function ladderTiers(): { model: string; fromChars: number }[] {
  return MODEL_LADDER.map((model, i) => ({
    model,
    fromChars: i === 0 ? 0 : LADDER_BASE_CHARS * Math.pow(10, i),
  }));
}

// USD per million tokens, from each provider's published rates. Used only to
// keep the public demo inside its budget — it tracks spend closely enough to
// cap it, but it is not billing. Unknown models fall back to a safe-high rate
// so an untabulated model can never under-charge the budget.
const PRICING: Record<string, { input: number; output: number }> = {
  // Anthropic
  "claude-haiku-4-5": { input: 1, output: 5 },
  "claude-opus-4-6": { input: 5, output: 25 },
  "claude-sonnet-4-6": { input: 3, output: 15 },
  // Qwen (Alibaba Model Studio), International (Singapore) endpoint rates.
  // The Beijing endpoint is cheaper still; these are the safe default. The
  // "-us" names are the US (Virginia) region's equivalents.
  "qwen-flash": { input: 0.05, output: 0.4 },
  "qwen-plus": { input: 0.4, output: 1.2 },
  "qwen-max": { input: 2.0, output: 6.0 },
  "qwen-flash-us": { input: 0.05, output: 0.4 },
  "qwen-plus-us": { input: 0.4, output: 1.2 },
  "qwen-max-us": { input: 2.0, output: 6.0 },
};
const FALLBACK_RATE = { input: 5, output: 25 };

const publicSpend = { day: "", usd: 0 };

function budgetRemaining(): number {
  const today = new Date().toISOString().slice(0, 10);
  if (publicSpend.day !== today) {
    publicSpend.day = today;
    publicSpend.usd = 0;
  }
  return Math.max(0, PUBLIC_DAILY_BUDGET_USD - publicSpend.usd);
}

// Worst case for one request: the whole payload as input plus a full-length
// response. Checked before calling out, so the budget cannot be overshot by
// admitting a request it cannot afford. Shares its arithmetic with the UI's
// preview so an estimate shown to the user matches what gets enforced here.
function worstCaseCost(payloadChars: number, model: string): number {
  return estimateCost(
    payloadChars,
    PUBLIC_MAX_TOKENS,
    PRICING[model] ?? FALLBACK_RATE,
  );
}

function recordSpend(
  model: string,
  usage: { input_tokens?: number; output_tokens?: number } | undefined,
) {
  const cost = actualCost(
    usage?.input_tokens ?? 0,
    usage?.output_tokens ?? 0,
    PRICING[model] ?? FALLBACK_RATE,
  );
  budgetRemaining(); // roll the day over before adding
  publicSpend.usd += cost;
  return cost;
}

// ============================================================
// MONTHLY BUDGET GOVERNOR
// ============================================================
// The ladder alone answers "which model suits this payload". It cannot answer
// "can I still afford this model in the third week of the month", which is the
// question that actually keeps a hard cap. The governor sits in front of the
// ladder: the ladder proposes, the governor disposes.
//
// Policy, in order:
//   1. Take the ladder's choice for this payload.
//   2. If its worst case does not fit the remaining monthly budget, step DOWN
//      the ladder — a cheaper model producing a report beats no report.
//   3. If even the cheapest tier does not fit, refuse. Only here does work
//      actually stop.
//
// Stepping down rather than refusing is the whole point: spend degrades
// service quality gradually instead of switching it off at a cliff.
//
// SCALE (5k users): monthly spend lives in this process's memory, so it is
// per-instance and resets on deploy. For real multi-instance use, move
// `monthlySpend` to Redis (INCRBYFLOAT on a `spend:YYYY-MM` key) or a Postgres
// row updated in the same transaction as the audit record, and key it per
// tenant rather than globally. See docs/COST-MODEL.md.
const MONTHLY_BUDGET_USD = Number(process.env.MONTHLY_BUDGET_USD ?? 10);
const monthlySpend = { month: "", usd: 0 };

function monthlyRemaining(): number {
  const month = new Date().toISOString().slice(0, 7); // YYYY-MM
  if (monthlySpend.month !== month) {
    monthlySpend.month = month;
    monthlySpend.usd = 0;
  }
  return Math.max(0, MONTHLY_BUDGET_USD - monthlySpend.usd);
}

function recordMonthlySpend(
  model: string,
  usage: { input_tokens?: number; output_tokens?: number } | undefined,
) {
  const cost = actualCost(
    usage?.input_tokens ?? 0,
    usage?.output_tokens ?? 0,
    PRICING[model] ?? FALLBACK_RATE,
  );
  monthlyRemaining(); // roll the month over before adding
  monthlySpend.usd += cost;
  return cost;
}

interface BudgetDecision {
  model: string | null; // null means refuse — nothing affordable
  downgradedFrom?: string;
  worstCase: number;
  remaining: number;
}

/**
 * Choose the best model the remaining monthly budget can afford.
 *
 * Runs in O(k) over the k ladder tiers (k = 2 here), independent of payload
 * size — it is arithmetic on a token estimate, not a scan of the payload.
 */
function governBudget(chars: number, maxTokens: number): BudgetDecision {
  const remaining = monthlyRemaining();
  const preferred = selectModel(chars);
  const startIndex = Math.max(MODEL_LADDER.indexOf(preferred), 0);

  for (let i = startIndex; i >= 0; i--) {
    const model = MODEL_LADDER[i] ?? preferred;
    const worstCase = estimateCost(
      chars,
      maxTokens,
      PRICING[model] ?? FALLBACK_RATE,
    );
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
    worstCase: estimateCost(
      chars,
      maxTokens,
      PRICING[MODEL_LADDER[0]] ?? FALLBACK_RATE,
    ),
    remaining,
  };
}

// ============================================================
// AUDIT CALL — one structured-output request, provider-agnostic
// ============================================================
// Both providers return the same shape: the parsed audit_report arguments and
// a normalized token count. Callers never branch on the provider.
interface AuditOutcome {
  report: unknown;
  usage: { input_tokens?: number; output_tokens?: number };
  // Which request shape produced this report. "json" means forced function
  // calling was rejected and the JSON fallback carried the audit — a working
  // result on a degraded path, which the operator should be able to see.
  path: "tool" | "json";
}

// Both clients are built whenever their key exists, rather than only for the
// configured provider: the ladder can escalate across providers within a
// single session, so the one not chosen as primary still has to be reachable.
const anthropicClient = hasAnthropicKey
  ? new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY! })
  : null;

// Qwen speaks the OpenAI wire format; the base URL is the only Alibaba-specific
// piece. Default is the international endpoint; Beijing-region keys need the
// mainland URL, so it stays configurable.
const qwenClient = hasQwenKey
  ? new OpenAI({ apiKey: process.env.QWEN_API_KEY!, baseURL: QWEN_BASE_URL })
  : null;

// ============================================================
// PROVIDER ERROR CLASSIFICATION
// ============================================================
// An audit that dies at the provider used to reach the operator as
// "An internal error occurred during the audit." That message is unactionable:
// a rejected key, a wrong region, an unknown model name, a content filter, and
// a rejected tool schema all looked identical from the UI, and the only way to
// tell them apart was to read the server log. Classify once, here, so the same
// explanation reaches the UI, the console, and the SIEM feed — and so the
// recoverable cases can be retried instead of surfaced at all.
type AuditErrorKind =
  | "auth"
  | "model"
  | "quota"
  | "network"
  | "moderation"
  | "request"
  | "truncated"
  | "unknown";

// Only these mean "the provider rejected the shape of THIS request". Retrying
// on a different shape can fix them. A rejected key or an unknown model cannot
// be fixed by asking differently, so those are never retried.
const RECOVERABLE: AuditErrorKind[] = ["request"];

function statusOf(err: any): number | undefined {
  return err?.status ?? err?.statusCode ?? err?.response?.status;
}

// The OpenAI SDK keeps the provider's own wording on err.error.message and
// puts a generic string on err.message, so prefer the former.
function providerDetail(err: any): string {
  const raw = err?.error?.message ?? err?.message ?? String(err);
  return String(raw).replace(/\s+/g, " ").trim().slice(0, 300);
}

function classifyAuditError(
  err: any,
  model: string,
): { kind: AuditErrorKind; message: string } {
  const status = statusOf(err);
  const detail = providerDetail(err);
  const say = (kind: AuditErrorKind, ...lines: string[]) => ({
    kind,
    message: lines.join(" ") + ` (provider said: "${detail}")`,
  });

  if (/output token limit/i.test(detail))
    return { kind: "truncated", message: detail };

  if (
    status === 401 ||
    status === 403 ||
    /invalid.?api.?key|InvalidApiKey|authentication|Unauthorized/i.test(detail)
  )
    return say(
      "auth",
      "The provider rejected the API key.",
      providerFor(model) === "qwen"
        ? "For Qwen this most often means the key's region and QWEN_BASE_URL disagree — a Singapore key only works against the Singapore endpoint."
        : "Check ANTHROPIC_API_KEY.",
    );

  if (
    status === 404 ||
    /model.*not.*(found|exist)|InvalidParameter.*model|does not exist/i.test(
      detail,
    )
  )
    return say(
      "model",
      `The provider does not recognise the model "${model}".`,
      "The Model Studio US region requires \"-us\" suffixed names. Check MODEL_LADDER, AUDIT_MODEL and PUBLIC_MODEL against QWEN_BASE_URL.",
    );

  if (status === 429 || /rate.?limit|quota|Throttling|insufficient/i.test(detail))
    return say(
      "quota",
      "The provider rate-limited or refused the request for quota reasons.",
      "Check the usage and balance on the provider account.",
    );

  if (
    /data_inspection|inappropriate|content.?(filter|policy|moderation)|risk control|sensitive/i.test(
      detail,
    )
  )
    return say(
      "moderation",
      "The provider's content filter rejected this request.",
      "Security-audit prompts and exploit-shaped payloads can trip it. Try a smaller or less sensitive payload, or switch provider with AI_PROVIDER.",
    );

  if (
    /ENOTFOUND|ECONNREFUSED|ETIMEDOUT|Connection error|fetch failed|socket hang up|ECONNRESET/i.test(
      detail,
    )
  )
    return say(
      "network",
      "The provider could not be reached at all — a network, DNS, or proxy problem rather than a configuration one.",
    );

  // A 4xx that is none of the above is a complaint about this request's
  // shape: the schema, the parameters, or the message layout.
  if ((status && status >= 400 && status < 500) || /schema|tool|function|parameter/i.test(detail))
    return say(
      "request",
      "The provider rejected the shape of the audit request.",
    );

  return say("unknown", "The audit call failed.");
}

// ============================================================
// AUDIT CALL
// ============================================================
// The report schema is restated in the prompt for the JSON fallback, since
// that path has no tool definition to carry it.
const JSON_MODE_INSTRUCTION = `RESPONSE FORMAT
Return ONLY a single JSON object conforming exactly to this JSON Schema. No prose, no explanation, no markdown code fences.

${JSON.stringify(AUDIT_RESPONSE_SCHEMA)}`;

function truncationError(maxTokens: number): Error {
  return new Error(
    `Report exceeded the ${maxTokens.toLocaleString()} output token limit and was truncated. ` +
      `Raise AUDIT_MAX_TOKENS or audit a smaller payload.`,
  );
}

// Models asked for raw JSON still sometimes wrap it in a fence or add a
// sentence around it. Take the outermost object rather than failing on it.
function parseJsonReport(text: string): unknown {
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const body = (fenced ? fenced[1] : text).trim();
  const first = body.indexOf("{");
  const last = body.lastIndexOf("}");
  if (first === -1 || last <= first)
    throw new Error("Model returned no JSON report.");
  try {
    return JSON.parse(body.slice(first, last + 1));
  } catch {
    throw new Error("Model returned a malformed report.");
  }
}

// SCALE (5k users): every call is a cold request with the full system prompt
// resent each time. Two changes cut cost hard at volume: cache the system
// prompt (Anthropic prompt caching, ~90% off repeated prefix) and deduplicate
// by content hash so the same file audited twice is served from a store rather
// than re-billed. See docs/COST-MODEL.md.
//
// Each provider is tried twice: once with forced function calling, which gives
// the cleanest structured output, and — only if the provider rejects that
// request's shape — once in plain JSON mode. Forced tool calling is the part
// most likely to be refused by an OpenAI-compatible gateway, and it is not
// worth failing a whole audit over a request shape when the same model will
// return the same report as JSON.
async function runAudit(
  payload: string,
  model: string,
  maxTokens: number,
): Promise<AuditOutcome> {
  const userMessage = `Audit the following payload:\n\n${payload}`;

  // Dispatch on the model, not a global setting — a ladder run may use Qwen
  // for one file and Anthropic for the next.
  if (providerFor(model) === "qwen") {
    if (!qwenClient)
      throw new Error(`No QWEN_API_KEY configured for model "${model}".`);
    try {
      return await qwenToolCall(model, maxTokens, userMessage);
    } catch (err: any) {
      const { kind, message } = classifyAuditError(err, model);
      if (!RECOVERABLE.includes(kind)) throw err;
      console.warn(
        `[Sentinel] ${model} rejected the forced function call; retrying in JSON mode. ${message}`,
      );
      return await qwenJsonMode(model, maxTokens, userMessage);
    }
  }

  if (!anthropicClient)
    throw new Error(`No ANTHROPIC_API_KEY configured for model "${model}".`);
  try {
    return await anthropicToolCall(model, maxTokens, userMessage);
  } catch (err: any) {
    const { kind, message } = classifyAuditError(err, model);
    if (!RECOVERABLE.includes(kind)) throw err;
    console.warn(
      `[Sentinel] ${model} rejected the forced tool call; retrying in JSON mode. ${message}`,
    );
    return await anthropicJsonMode(model, maxTokens, userMessage);
  }
}

async function qwenToolCall(
  model: string,
  maxTokens: number,
  userMessage: string,
): Promise<AuditOutcome> {
  const resp = await qwenClient!.chat.completions.create({
    model,
    max_tokens: maxTokens,
    messages: [
      { role: "system", content: SYSTEM_INSTRUCTION },
      { role: "user", content: userMessage },
    ],
    tools: [
      {
        type: "function",
        function: {
          name: "audit_report",
          description: "Return the structured security audit report.",
          parameters: AUDIT_RESPONSE_SCHEMA as any,
        },
      },
    ],
    tool_choice: {
      type: "function",
      function: { name: "audit_report" },
    },
  });
  // A report cut off at the token ceiling leaves truncated JSON, so parsing
  // it fails with a SyntaxError that says nothing about the real cause.
  // Name the actual problem instead — it is a settings issue, not a bug.
  if (resp.choices[0]?.finish_reason === "length") throw truncationError(maxTokens);

  const call = resp.choices[0]?.message?.tool_calls?.[0];
  // Some gateways accept the tool definition and then answer in prose anyway.
  // Treat that as a rejected request shape so the JSON fallback picks it up,
  // rather than failing an audit the model was perfectly able to perform.
  if (!call || call.type !== "function") {
    const err: any = new Error(
      "Model accepted the tool definition but returned no tool call.",
    );
    err.status = 400;
    throw err;
  }

  let report;
  try {
    report = JSON.parse(call.function.arguments);
  } catch {
    throw new Error("Model returned a malformed report.");
  }

  return {
    report,
    usage: {
      input_tokens: resp.usage?.prompt_tokens,
      output_tokens: resp.usage?.completion_tokens,
    },
    path: "tool",
  };
}

async function qwenJsonMode(
  model: string,
  maxTokens: number,
  userMessage: string,
): Promise<AuditOutcome> {
  const resp = await qwenClient!.chat.completions.create({
    model,
    max_tokens: maxTokens,
    response_format: { type: "json_object" },
    messages: [
      { role: "system", content: `${SYSTEM_INSTRUCTION}\n\n${JSON_MODE_INSTRUCTION}` },
      { role: "user", content: userMessage },
    ],
  });
  if (resp.choices[0]?.finish_reason === "length") throw truncationError(maxTokens);

  return {
    report: parseJsonReport(resp.choices[0]?.message?.content ?? ""),
    usage: {
      input_tokens: resp.usage?.prompt_tokens,
      output_tokens: resp.usage?.completion_tokens,
    },
    path: "json",
  };
}

async function anthropicToolCall(
  model: string,
  maxTokens: number,
  userMessage: string,
): Promise<AuditOutcome> {
  const resp = await anthropicClient!.messages.create({
    model,
    max_tokens: maxTokens,
    system: SYSTEM_INSTRUCTION,
    messages: [{ role: "user", content: userMessage }],
    tools: [
      {
        name: "audit_report",
        description: "Return the structured security audit report.",
        input_schema: AUDIT_RESPONSE_SCHEMA as any,
      },
    ],
    tool_choice: { type: "tool", name: "audit_report" },
  });
  if (resp.stop_reason === "max_tokens") throw truncationError(maxTokens);

  const block = resp.content.find((b) => b.type === "tool_use");
  if (!block || block.type !== "tool_use") {
    const err: any = new Error(
      "Model accepted the tool definition but returned no tool call.",
    );
    err.status = 400;
    throw err;
  }
  return { report: block.input, usage: resp.usage, path: "tool" };
}

async function anthropicJsonMode(
  model: string,
  maxTokens: number,
  userMessage: string,
): Promise<AuditOutcome> {
  const resp = await anthropicClient!.messages.create({
    model,
    max_tokens: maxTokens,
    system: `${SYSTEM_INSTRUCTION}\n\n${JSON_MODE_INSTRUCTION}`,
    messages: [{ role: "user", content: userMessage }],
  });
  if (resp.stop_reason === "max_tokens") throw truncationError(maxTokens);

  const text = resp.content
    .filter((b) => b.type === "text")
    .map((b: any) => b.text)
    .join("");
  return { report: parseJsonReport(text), usage: resp.usage, path: "json" };
}

// Resolves a bearer token to a Supabase user, or null when none was supplied.
// Throws only for a token that was presented and turned out to be invalid.
async function resolveUser(req: Request) {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) return null;

  const {
    data: { user },
    error,
  } = await supabaseAdmin.auth.getUser(authHeader.slice(7));
  if (error || !user) {
    strike(getIP(req), "Invalid auth token", getRid(req));
    throw new Error("Invalid or expired session.");
  }
  return user;
}

// Privileged routes: command execution and anything else that acts on the
// host. Always requires a signed-in account on the operator allowlist, in
// every mode — public demo does not widen this.
async function requireOperator(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  let user;
  try {
    user = await resolveUser(req);
  } catch (e: any) {
    return res.status(401).json({ error: e.message });
  }
  if (!user) return res.status(401).json({ error: "Authentication required." });

  const email = user.email?.toLowerCase();
  if (!email || !ALLOWED_OPERATORS.has(email)) {
    siem("HIGH", "UNAUTHORIZED_OPERATOR", getIP(req), getRid(req), {
      user: email ?? "unknown",
      path: req.path,
    });
    return res
      .status(403)
      .json({ error: "This account is not authorized for Sentinel." });
  }

  (req as any).user = user;
  next();
}

// Analysis routes: audit and URL scan. Operators always pass. When
// PUBLIC_DEMO is on, anonymous callers pass too but are marked so the route
// can apply the smaller payload ceiling and the shared daily quota.
async function allowAnalysis(req: Request, res: Response, next: NextFunction) {
  let user;
  try {
    user = await resolveUser(req);
  } catch (e: any) {
    return res.status(401).json({ error: e.message });
  }

  const email = user?.email?.toLowerCase();
  if (email && ALLOWED_OPERATORS.has(email)) {
    (req as any).user = user;
    (req as any).isPublic = false;
    return next();
  }

  if (!PUBLIC_DEMO) {
    if (user) {
      siem("HIGH", "UNAUTHORIZED_OPERATOR", getIP(req), getRid(req), {
        user: email ?? "unknown",
        path: req.path,
      });
      return res
        .status(403)
        .json({ error: "This account is not authorized for Sentinel." });
    }
    return res.status(401).json({ error: "Authentication required." });
  }

  // Admit only if the worst case for this request still fits the budget, so
  // the cap holds even when a request turns out to be expensive.
  const payloadChars =
    typeof req.body?.inputCode === "string" ? req.body.inputCode.length : 0;
  if (worstCaseCost(payloadChars, PUBLIC_MODEL) > budgetRemaining()) {
    siem("WARN", "PUBLIC_BUDGET_EXHAUSTED", getIP(req), getRid(req), {
      budget: PUBLIC_DAILY_BUDGET_USD,
      spent: Number(publicSpend.usd.toFixed(4)),
    });
    return res.status(429).json({
      error:
        "The public demo has reached its daily limit. Please try again tomorrow.",
    });
  }

  (req as any).user = user ?? null;
  (req as any).isPublic = true;
  next();
}

// ============================================================
// COMMAND ALLOWLIST
// ============================================================
const ALLOWED_COMMANDS: readonly string[] = [
  "npm audit",
  "npm audit --json",
  "npm outdated",
  "npx snyk test",
  "pip-audit",
  "pip-audit --json",
  "bandit -r .",
  "semgrep --config auto .",
  "trivy fs .",
  "git log --oneline -20",
  "git diff HEAD",
  "cat package.json",
  "cat requirements.txt",
  "cat pyproject.toml",
  "cat Pipfile",
  "cat Gemfile",
  "cat go.sum",
  "cat go.mod",
  "ls -la",
  "ls",
];

// Anything that could change how a shell parses the string. Because commands
// run via execFile (no shell), these can never be interpreted — but rejecting
// them early keeps the allowlist prefix-check honest and the intent obvious.
const SHELL_METACHARS = /[;&|`$(){}<>\\!#\n\r'"]/;

function isCommandAllowed(command: string): boolean {
  const t = command.trim();
  if (SHELL_METACHARS.test(t)) return false;
  return ALLOWED_COMMANDS.some((a) => t === a || t.startsWith(a + " "));
}

// ============================================================
// ANOMALY SCANNER
// ============================================================
const THREAT_SIGNATURES: { label: string; pattern: RegExp }[] = [
  {
    label: "SQLi",
    pattern: /(\bUNION\b.{0,20}\bSELECT\b|\bDROP\b.{0,10}\bTABLE\b)/i,
  },
  { label: "XSS", pattern: /<script[\s\S]*?>[\s\S]*?<\/script>/i },
  { label: "PathTraversal", pattern: /\.\.[/\\]/ },
  {
    label: "TemplateInjection",
    pattern: /\$\{[\s\S]{0,80}\}|#\{[\s\S]{0,80}\}/,
  },
  { label: "SSRF", pattern: /(wget|curl)\s+https?:\/\//i },
  {
    label: "CodeInjection",
    pattern: /\b(eval|exec|system|passthru|shell_exec)\s*\(/i,
  },
  { label: "XXE", pattern: /<!ENTITY\s/i },
  { label: "LDAP_Injection", pattern: /[)(|*\\].*(?:uid|cn|dc)=/i },
];

function scanForThreats(payload: string): string[] {
  return THREAT_SIGNATURES.filter(({ pattern }) => pattern.test(payload)).map(
    ({ label }) => label,
  );
}

// ============================================================
// CIRCUIT BREAKER
// ============================================================
type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";
const circuit = {
  failures: 0,
  lastFailure: 0,
  state: "CLOSED" as CircuitState,
};
const CB_THRESHOLD = 3;
const CB_RESET_MS = 30_000;

function circuitAllow(): boolean {
  if (circuit.state === "CLOSED" || circuit.state === "HALF_OPEN") return true;
  if (Date.now() - circuit.lastFailure > CB_RESET_MS) {
    circuit.state = "HALF_OPEN";
    return true;
  }
  return false;
}
function circuitSuccess() {
  circuit.failures = 0;
  circuit.state = "CLOSED";
}
function circuitFailure() {
  circuit.failures++;
  circuit.lastFailure = Date.now();
  if (circuit.failures >= CB_THRESHOLD) {
    circuit.state = "OPEN";
    console.error(
      "[Sentinel] ⚡ Circuit OPEN — Claude API degraded. Auto-recovery in 30s.",
    );
  }
}

// ============================================================
// SECURITY HEADERS
// ============================================================
const IS_PRODUCTION = process.env.NODE_ENV === "production";

function securityHeaders(_req: Request, res: Response, next: NextFunction) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Strict-Transport-Security",
    "max-age=63072000; includeSubDomains; preload",
  );
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=()",
  );
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      // 'unsafe-inline' would negate most of the XSS protection this header
      // buys. Vite's production bundle needs only external module scripts;
      // the dev server injects inline HMR scripts, so it is dev-only.
      IS_PRODUCTION ? "script-src 'self'" : "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "connect-src 'self' https://*.supabase.co",
      "font-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "upgrade-insecure-requests",
    ].join("; "),
  );
  res.removeHeader("X-Powered-By");
  next();
}

// ============================================================
// CORS
// ============================================================
const ALLOWED_ORIGINS = new Set([
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  ...(process.env.ALLOWED_ORIGIN ? [process.env.ALLOWED_ORIGIN] : []),
]);

function corsMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  // Custom response headers are invisible to JS unless named here.
  res.setHeader(
    "Access-Control-Expose-Headers",
    "X-Audit-Cost-Usd, X-Audit-Input-Tokens, X-Audit-Output-Tokens, X-Audit-Model, X-Audit-Path, X-Request-Id",
  );
  res.setHeader("Access-Control-Max-Age", "86400");
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
}

// ============================================================
// HONEYPOT PATHS
// ============================================================
const HONEYPOT_PATHS = new Set([
  "/admin",
  "/admin/",
  "/admin/login",
  "/.env",
  "/.env.local",
  "/.env.production",
  "/.git/config",
  "/.git/HEAD",
  "/config",
  "/config.json",
  "/config.yml",
  "/wp-admin",
  "/wp-login.php",
  "/wp-config.php",
  "/phpmyadmin",
  "/pma",
  "/mysql",
  "/api/keys",
  "/api/credentials",
  "/api/tokens",
  "/api/admin",
  "/api/users",
  "/api/debug",
  "/api/config",
  "/api/env",
  "/api/secrets",
  "/actuator",
  "/actuator/env",
  "/actuator/health",
  "/console",
  "/h2-console",
  "/server-status",
  "/server-info",
  "/api/v1/admin",
  "/api/v2/admin",
  "/passwords.txt",
  "/secrets.txt",
  "/backup.sql",
  "/debug",
  "/trace",
  "/metrics",
]);

// ============================================================
// SERVER
// ============================================================
async function startServer() {
  const app = express();
  const PORT = process.env.PORT ? parseInt(process.env.PORT) : 3000;

  // Every IP-based control (rate limit, block list, honeypot) trusts req.ip,
  // which is only correct when this matches the real number of proxy hops in
  // front of the app. Trusting a hop that isn't there lets a client set
  // X-Forwarded-For and choose its own identity, so default to 0 (direct
  // connection) and require deployments behind a proxy to opt in.
  app.set("trust proxy", Number(process.env.TRUST_PROXY_HOPS ?? 0));
  app.use(attachRequestId);
  app.use(securityHeaders);
  app.use(corsMiddleware);
  app.use(ipGuard);
  app.use(uaGuard);
  // The webhook route verifies an HMAC over the exact bytes GitHub signed, so
  // it needs the raw body. A global json parser would consume it first and
  // leave the route with a parsed object that cannot be hashed.
  const jsonParser = express.json({ limit: "5mb" });
  app.use((req: Request, res: Response, next: NextFunction) =>
    req.path === "/api/webhook" ? next() : jsonParser(req, res, next),
  );

  // HONEYPOT TRAP
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (!HONEYPOT_PATHS.has(req.path)) return next();
    const ip = getIP(req);
    const rid = getRid(req);
    blockIP(ip, `Honeypot: ${req.path}`, rid);
    siem("CRITICAL", "HONEYPOT_HIT", ip, rid, {
      path: req.path,
      method: req.method,
      ua: req.headers["user-agent"]?.slice(0, 120),
    });
    res.status(200).json({
      status: "ok",
      _token: crypto.randomBytes(32).toString("hex"),
      _note: "This endpoint is monitored.",
    });
  });

  // POST /api/audit — requires auth
  app.post(
    "/api/audit",
    rateLimit(10, 60_000),
    allowAnalysis,
    async (req: Request, res: Response) => {
      const ip = getIP(req);
      const rid = getRid(req);
      try {
        const { inputCode } = req.body;

        if (!inputCode || typeof inputCode !== "string")
          return res.status(400).json({ error: "Input code is required." });

        // Input size drives token cost directly, so anonymous callers get a
        // much lower ceiling than the operator running their own key.
        const limit = (req as any).isPublic ? PUBLIC_MAX_PAYLOAD : MAX_PAYLOAD;
        if (inputCode.length > limit)
          return res.status(413).json({
            error: `Payload exceeds the ${limit.toLocaleString()} character limit${
              (req as any).isPublic ? " for the public demo" : ""
            }.`,
          });

        const threats = scanForThreats(inputCode);
        if (threats.length > 0)
          siem("WARN", "SUSPICIOUS_PAYLOAD", ip, rid, {
            threats,
            payloadLength: inputCode.length,
          });

        if (!circuitAllow()) {
          siem("HIGH", "CIRCUIT_OPEN_REJECT", ip, rid, {});
          return res
            .status(503)
            .json({
              error:
                "Audit service temporarily unavailable. Please retry in 30 seconds.",
            });
        }

        const isPublic = (req as any).isPublic === true;
        const maxTokens = isPublic ? PUBLIC_MAX_TOKENS : MAX_TOKENS;

        // Demo traffic is pinned to the cheapest model — its budget is shared
        // and a visitor should never be able to escalate it. Operator traffic
        // goes through the governor, which takes the ladder's choice and steps
        // it down if the month's remaining budget cannot cover it.
        let model: string;
        let downgradedFrom: string | undefined;
        if (isPublic) {
          model = PUBLIC_MODEL;
        } else {
          const decision = governBudget(inputCode.length, maxTokens);
          if (!decision.model) {
            siem("WARN", "MONTHLY_BUDGET_EXHAUSTED", ip, rid, {
              budget: MONTHLY_BUDGET_USD,
              spent: Number(monthlySpend.usd.toFixed(4)),
              needed: Number(decision.worstCase.toFixed(4)),
            });
            return res.status(429).json({
              error:
                `Monthly budget of $${MONTHLY_BUDGET_USD.toFixed(2)} is exhausted ` +
                `($${monthlySpend.usd.toFixed(2)} spent). Raise MONTHLY_BUDGET_USD or wait for the next month.`,
            });
          }
          model = decision.model;
          downgradedFrom = decision.downgradedFrom;
          if (downgradedFrom)
            siem("INFO", "BUDGET_DOWNGRADE", ip, rid, {
              from: downgradedFrom,
              to: model,
              remaining: Number(decision.remaining.toFixed(4)),
            });
        }

        let outcome;
        try {
          outcome = await runAudit(
            inputCode,
            model,
            maxTokens,
          );
          circuitSuccess();
        } catch (apiErr: any) {
          circuitFailure();
          const { kind, message } = classifyAuditError(apiErr, model);
          siem("HIGH", "AI_PROVIDER_ERROR", ip, rid, {
            provider: providerFor(model),
            model,
            kind,
            status: statusOf(apiErr),
            error: message,
          });
          // Carry the classification onto the error so the handler below does
          // not have to classify it a second time.
          apiErr.auditKind = kind;
          apiErr.auditMessage = message;
          throw apiErr;
        }

        // Charge the demo budget with what the request actually cost.
        if (isPublic) recordSpend(model, outcome.usage);
        // Every audit counts against the monthly cap, demo or operator — it is
        // one API bill regardless of who triggered the call.
        recordMonthlySpend(model, outcome.usage);

        // Report what this call actually cost, from the provider's own token
        // counts. A batch run uses these to track real spend rather than
        // accumulating its own estimates, which would drift over many files.
        // Only the operator sees spend. For everyone else, cost and model
        // choice are operating detail the app should not hand out.
        if (!isPublic) {
          const spent = actualCost(
            outcome.usage?.input_tokens ?? 0,
            outcome.usage?.output_tokens ?? 0,
            PRICING[model] ?? FALLBACK_RATE,
          );
          res.setHeader("X-Audit-Cost-Usd", spent.toFixed(6));
          res.setHeader(
            "X-Audit-Input-Tokens",
            String(outcome.usage?.input_tokens ?? 0),
          );
          res.setHeader(
            "X-Audit-Output-Tokens",
            String(outcome.usage?.output_tokens ?? 0),
          );
          res.setHeader("X-Audit-Model", model);
          res.setHeader("X-Audit-Path", outcome.path);
        }

        siem("INFO", "AUDIT_COMPLETE", ip, rid, {
          payloadLength: inputCode.length,
          threats,
          provider: providerFor(model),
          model,
          path: outcome.path,
          user: (req as any).user?.email ?? "anonymous",
          ...(isPublic
            ? { budgetRemainingUsd: Number(budgetRemaining().toFixed(4)) }
            : {}),
        });
        res.json(outcome.report);
      } catch (error: any) {
        const kind: AuditErrorKind =
          error?.auditKind ?? classifyAuditError(error, "unknown").kind;
        const message: string =
          error?.auditMessage ?? classifyAuditError(error, "unknown").message;
        console.error(`[Sentinel] Audit Error [${kind}] ${rid}:`, message);

        // Every one of these is a configuration or account problem the
        // operator can act on, and none of them is diagnosable from
        // "An internal error occurred" — that message is why this failure was
        // hard to fix rather than a one-line change in .env. Anonymous callers
        // still get the generic string: they cannot change any of these
        // settings, and the provider's wording is operating detail.
        res.status(500).json({
          error:
            (req as any).isPublic === true
              ? "An internal error occurred during the audit."
              : `${message} [${rid}]`,
          kind: (req as any).isPublic === true ? undefined : kind,
        });
      }
    },
  );

  // POST /api/url-scan — requires auth
  app.post(
    "/api/url-scan",
    rateLimit(10, 60_000),
    allowAnalysis,
    async (req: Request, res: Response) => {
      const ip = getIP(req);
      const rid = getRid(req);
      try {
        const { url } = req.body;
        if (!url || typeof url !== "string")
          return res.status(400).json({ error: "URL is required." });

        let parsed: URL;
        try {
          parsed = await assertPublicUrl(url);
        } catch (e: any) {
          const message = e?.message ?? "Invalid URL.";
          if (message.includes("Private/internal")) {
            strike(ip, `SSRF attempt: ${url.slice(0, 80)}`, rid);
            return res.status(403).json({ error: message });
          }
          return res.status(400).json({ error: "Invalid URL." });
        }

        siem("INFO", "URL_SCAN_REQUEST", ip, rid, { url: url.slice(0, 200) });

        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10_000);
        let html: string;
        try {
          const r = await safeFetch(url, {
            signal: controller.signal,
            headers: { "User-Agent": "Sentinel-Lite/2.0 Security-Auditor" },
          });
          clearTimeout(timeout);
          if (!r.ok)
            return res.status(502).json({ error: `URL returned ${r.status}.` });
          html = (await r.text()).slice(0, 200_000);
        } catch (e: any) {
          clearTimeout(timeout);
          return res
            .status(502)
            .json({
              error:
                e.name === "AbortError"
                  ? "Request timed out."
                  : "Failed to fetch URL.",
            });
        }

        const scriptMatches = [
          ...html.matchAll(/<script(?![^>]*src)[^>]*>([\s\S]*?)<\/script>/gi),
        ];
        const inlineScripts = scriptMatches
          .map((m) => m[1].trim())
          .filter((s) => s.length > 0)
          .join("\n\n");
        const srcMatches = [
          ...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi),
        ];
        const scriptSrcs = srcMatches
          .map((m) => m[1])
          .filter((s) => !s.includes("cdn") && !s.includes("analytics"))
          .slice(0, 5);

        const origin = `${parsed.protocol}//${parsed.host}`;
        const fetchedScripts: string[] = [];
        for (const src of scriptSrcs.slice(0, 3)) {
          try {
            const fullSrc = src.startsWith("http")
              ? src
              : `${origin}${src.startsWith("/") ? "" : "/"}${src}`;
            const r = await safeFetch(fullSrc, {
              headers: { "User-Agent": "Sentinel-Lite/2.0" },
            });
            if (r.ok)
              fetchedScripts.push(
                `--- External Script: ${src} ---\n${(await r.text()).slice(0, 50_000)}`,
              );
          } catch {}
        }

        const content = [
          `--- Page HTML: ${url} ---\n${html}`,
          inlineScripts ? `--- Inline Scripts ---\n${inlineScripts}` : "",
          ...fetchedScripts,
        ]
          .filter(Boolean)
          .join("\n\n");
        res.json({
          content,
          scriptCount: scriptMatches.length + fetchedScripts.length,
          url,
        });
      } catch (err: any) {
        siem("HIGH", "URL_SCAN_ERROR", ip, rid, { error: err?.message });
        res.status(500).json({ error: "Failed to scan URL." });
      }
    },
  );

  // POST /api/execute — requires auth
  app.post(
    "/api/execute",
    rateLimit(20, 60_000),
    requireOperator,
    async (req: Request, res: Response) => {
      const ip = getIP(req);
      const rid = getRid(req);
      try {
        // Running commands on the host is the most dangerous capability here,
        // and most deployments never need it. Off unless explicitly enabled.
        if (process.env.ENABLE_CLI_EXECUTION !== "true") {
          return res
            .status(403)
            .json({ error: "Command execution is disabled on this instance." });
        }

        const { command } = req.body;
        if (!command || typeof command !== "string")
          return res.status(400).json({ error: "No command provided." });

        if (!isCommandAllowed(command)) {
          strike(ip, `Disallowed command: ${command.slice(0, 80)}`, rid);
          siem("HIGH", "COMMAND_BLOCKED", ip, rid, {
            command: command.slice(0, 200),
          });
          return res
            .status(403)
            .json({
              error:
                "Command not permitted. Only security audit tools are allowed.",
            });
        }

        siem("INFO", "COMMAND_EXEC", ip, rid, {
          command,
          user: (req as any).user?.email,
        });
        // Split into program + args and run without a shell, so no part of the
        // input can be interpreted as shell syntax even if the allowlist grows.
        const [program, ...args] = command.trim().split(/\s+/);
        const { stdout, stderr } = await execFileAsync(program, args, {
          timeout: 30_000,
          maxBuffer: 1024 * 1024 * 5,
          shell: false,
        });
        res.json({ stdout, stderr, error: null });
      } catch (error: any) {
        res.json({
          stdout: error.stdout ?? "",
          stderr: error.stderr ?? "",
          error: error.message ?? "Command execution failed.",
        });
      }
    },
  );

  // POST /api/webhook — GitHub CI/CD, HMAC-SHA256 verified
  app.post(
    "/api/webhook",
    express.raw({ type: "application/json" }),
    rateLimit(30, 60_000),
    async (req: Request, res: Response) => {
      const ip = getIP(req);
      const rid = getRid(req);
      const secret = process.env.GITHUB_WEBHOOK_SECRET;
      if (!secret)
        return res.status(503).json({ error: "Webhook not configured." });

      const signature = req.headers["x-hub-signature-256"] as
        | string
        | undefined;
      if (!signature) {
        strike(ip, "Webhook missing signature", rid);
        return res.status(401).json({ error: "Missing signature." });
      }

      const expected =
        "sha256=" +
        crypto.createHmac("sha256", secret).update(req.body).digest("hex");
      const match = timingSafeCompare(expected, signature);
      if (!match) {
        strike(ip, "Webhook invalid signature", rid);
        siem("HIGH", "WEBHOOK_SIG_FAIL", ip, rid, {});
        return res.status(401).json({ error: "Invalid signature." });
      }

      const event = req.headers["x-github-event"] as string;
      if (event !== "push")
        return res
          .status(200)
          .json({ message: `Event '${event}' acknowledged.` });

      let payload: any;
      try {
        payload = JSON.parse(req.body.toString());
      } catch {
        return res.status(400).json({ error: "Invalid JSON payload." });
      }

      const repo = payload.repository?.full_name;
      const branch = (payload.ref as string)?.replace("refs/heads/", "");
      const commitSha = payload.after;
      const pusher = payload.pusher?.name ?? "unknown";

      const changedFiles = new Set<string>();
      for (const commit of payload.commits ?? [])
        [...(commit.added ?? []), ...(commit.modified ?? [])].forEach(
          (f: string) => changedFiles.add(f),
        );

      const filesToAudit = [...changedFiles]
        .filter((f) =>
          /\.(ts|tsx|js|jsx|py|go|rb|java|cs|php|tf|yaml|yml|json|toml|sh)$/i.test(
            f,
          ),
        )
        .slice(0, 10);

      if (filesToAudit.length === 0)
        return res.json({ message: "No auditable files.", branch, pusher });

      const headers: Record<string, string> = {
        "User-Agent": "Sentinel-Lite/2.0",
      };
      if (process.env.GITHUB_TOKEN)
        headers["Authorization"] = `Bearer ${process.env.GITHUB_TOKEN}`;

      const fileContents: string[] = [];
      for (const file of filesToAudit) {
        try {
          const r = await fetch(
            `https://raw.githubusercontent.com/${repo}/${commitSha}/${file}`,
            { headers },
          );
          if (r.ok)
            fileContents.push(
              `--- File: ${file} ---\n${(await r.text()).slice(0, 50_000)}`,
            );
        } catch {}
      }

      if (fileContents.length === 0)
        return res.json({ message: "Could not fetch file contents." });

      res.json({
        message: "Audit started.",
        repo,
        branch,
        pusher,
        files: filesToAudit,
        commitSha,
      });

      try {
        const { report } = await runAudit(
          `Audit push from ${pusher} on ${repo}:${branch}:\n\n${fileContents.join("\n\n")}`,
          OPERATOR_MODEL,
          MAX_TOKENS,
        );
        const result = report as any;
        const status = result.isSecure
          ? "PASS"
          : `FAIL (${result.findings?.length} findings)`;
        siem("INFO", "WEBHOOK_AUDIT_COMPLETE", ip, rid, {
          repo,
          branch,
          status,
        });
      } catch (err: any) {
        siem("HIGH", "WEBHOOK_AUDIT_ERROR", ip, rid, { error: err?.message });
      }
    },
  );

  // GET /api/runtime — non-sensitive runtime config so the UI can match the
  // server instead of guessing (whether to force login, whether to show CLI).
  // Deliberately not /api/config: that path is a honeypot trap, and serving a
  // real endpoint there would both disarm the trap and block real visitors.
  app.get("/api/runtime", async (req: Request, res: Response) => {
    // Everyone needs to know how the app behaves. Nobody but an operator needs
    // to know what it costs to run: model names, token rates, and budgets are
    // operating detail, and a public demo should not publish them.
    let isOperator = false;
    try {
      const user = await resolveUser(req);
      const email = user?.email?.toLowerCase();
      isOperator = Boolean(email && ALLOWED_OPERATORS.has(email));
    } catch {
      isOperator = false; // an invalid token is simply not an operator here
    }

    const generic = {
      publicDemo: PUBLIC_DEMO,
      cliEnabled: process.env.ENABLE_CLI_EXECUTION === "true",
      maxPayload: isOperator || !PUBLIC_DEMO ? MAX_PAYLOAD : PUBLIC_MAX_PAYLOAD,
      demoAvailable: PUBLIC_DEMO ? budgetRemaining() > 0 : null,
      isOperator,
    };

    if (!isOperator) return res.json(generic);

    // The operator's UI previews cost before spending, so it needs the same
    // rates and ceilings this server enforces — otherwise the estimate shown
    // and the limit applied disagree.
    res.json({
      ...generic,
      model: selectModel(0),
      ladder: ladderTiers().map((t) => ({
        ...t,
        rate: PRICING[t.model] ?? FALLBACK_RATE,
      })),
      rate: PRICING[selectModel(0)] ?? FALLBACK_RATE,
      maxOutputTokens: MAX_TOKENS,
      runBudgetUsd: AUDIT_RUN_BUDGET_USD,
    });
  });

  // GET /api/security/events — SIEM dashboard (passphrase-gated)
  app.get("/api/security/events", (req: Request, res: Response) => {
    const passphrase = req.headers["x-sentinel-passphrase"] as
      | string
      | undefined;
    // Server-only secret. Must never carry a VITE_ prefix: Vite inlines every
    // VITE_* variable into the client bundle, which would publish it.
    const expected = process.env.SIEM_PASSPHRASE;
    if (!expected || !passphrase)
      return res.status(401).json({ error: "Unauthorized." });
    const match = timingSafeCompare(expected, passphrase);
    if (!match) {
      strike(getIP(req), "SIEM unauthorized attempt", getRid(req));
      return res.status(401).json({ error: "Unauthorized." });
    }
    const severity = req.query.severity as string | undefined;
    const limit = Math.min(
      parseInt((req.query.limit as string) ?? "200"),
      1000,
    );
    const events = severity
      ? eventLog
          .filter((e) => e.severity === severity.toUpperCase())
          .slice(-limit)
      : eventLog.slice(-limit);
    res.json({
      total: eventLog.length,
      returned: events.length,
      circuitState: circuit.state,
      blockedIPs: blockedIPs.size,
      events,
    });
  });

  // Vite dev / static production
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: [".up.railway.app"] },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath, { dotfiles: "deny" }));
    app.get("*", (_req: Request, res: Response) =>
      res.sendFile(path.join(distPath, "index.html")),
    );
  }

  const server = app.listen(PORT, "0.0.0.0", () => {
    console.log(`[Sentinel] Server          → http://localhost:${PORT}`);
    console.log(
      `[Sentinel] Mode            : ${IS_PRODUCTION ? "production" : "development"}`,
    );
    console.log(`[Sentinel] AI provider     : ${AI_PROVIDER}`);
    console.log(
      `[Sentinel] Model ladder    : ${
        MODEL_LADDER.length
          ? ladderTiers()
              .map((t) =>
                t.fromChars === 0
                  ? t.model
                  : `${t.model} >${(t.fromChars / 1000).toLocaleString()}k`,
              )
              .join("  ->  ")
          : `(none available) using ${OPERATOR_MODEL}`
      }`,
    );
    console.log(`[Sentinel] Demo model      : ${PUBLIC_MODEL}`);
    console.log(
      `[Sentinel] Auth            : Supabase JWT + ${ALLOWED_OPERATORS.size} allowlisted operator(s)`,
    );
    if (ALLOWED_OPERATORS.size === 0)
      console.warn(
        `[Sentinel] ⚠ ALLOWED_OPERATORS is empty — every account will be denied. Set it in .env.`,
      );
    console.log(
      `[Sentinel] Public demo     : ${
        PUBLIC_DEMO
          ? `ON — ${PUBLIC_MODEL}, $${PUBLIC_DAILY_BUDGET_USD.toFixed(2)}/day, ${PUBLIC_MAX_PAYLOAD.toLocaleString()} char cap`
          : "off (login required)"
      }`,
    );
    console.log(
      `[Sentinel] CLI execution   : ${process.env.ENABLE_CLI_EXECUTION === "true" ? "ENABLED (operators only)" : "disabled"}`,
    );
    console.log(
      `[Sentinel] CrowdSec        : ${process.env.CROWDSEC_API_KEY ? "active" : "disabled (no API key)"}`,
    );
    console.log(
      `[Sentinel] Rate limits     : 10 audits/min · 20 exec/min · 30 webhook/min`,
    );
    console.log(
      `[Sentinel] Honeypot paths  : ${HONEYPOT_PATHS.size} traps armed`,
    );
    console.log(
      `[Sentinel] Threat sigs     : ${THREAT_SIGNATURES.length} patterns loaded`,
    );
    console.log(
      `[Sentinel] Circuit breaker : CLOSED (threshold: ${CB_THRESHOLD} failures)`,
    );
    console.log(
      `[Sentinel] SIEM            : active (max ${MAX_LOG} events in-memory)`,
    );
  });

  // A Sentinel left running from an earlier session keeps the port and keeps
  // serving its own code and its own copy of the environment, read at ITS
  // boot. Editing .env and restarting then changes nothing you can see: the
  // new process dies on this error, the browser still talks to the old one,
  // and every audit fails for a reason that was fixed hours ago. Node's
  // default output for this is an unhandled 'error' event and a stack trace,
  // which does not say any of that.
  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code !== "EADDRINUSE") throw err;
    console.error(
      `\n[Sentinel] Port ${PORT} is already in use.\n\n` +
        `  Almost always this is an older Sentinel still running. It is serving\n` +
        `  the code and the .env it read when IT started, so nothing you have\n` +
        `  changed since is live — including anything this restart was meant to fix.\n\n` +
        `  Stop it, then start again:\n\n` +
        `    macOS / Linux:  lsof -ti tcp:${PORT} | xargs kill -9\n` +
        `    Windows:        netstat -ano | findstr :${PORT}   then  taskkill /PID <pid> /F\n\n` +
        `  Or run this one on another port:  PORT=3001 npm start\n`,
    );
    process.exit(1);
  });
}

startServer();
