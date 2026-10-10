
import type Anthropic from "@anthropic-ai/sdk";
import type OpenAI from "openai";
import {
  SYSTEM_INSTRUCTION,
  AUDIT_RESPONSE_SCHEMA,
} from "../../constants.js";
import { providerFor } from "../01-config/env.js";
import { anthropicClient, qwenClient } from "./providers.js";
import { classifyAuditError, RECOVERABLE } from "./errors.js";
import type { TokenUsage } from "./budget.js";
import { scanForSecrets } from "../03-detect/secret.js";
import { scanDependencies, DEPENDENCY_SCAN } from "../03-detect/dependency.js";
import { rulePackFor, rulePackEnabled, selectRules } from "./rules.js";
import {
  newLedger,
  stepNotRun,
  stepRan,
  timeStep,
  type Ledger,
} from "./ledger.js";
import type { AuditResult, Finding } from "../../types.js";

export interface AuditOutcome {
  report: unknown;
  usage: TokenUsage;
  
  ledger?: Ledger;
  
  path: "tool" | "json";
}



const JSON_MODE_INSTRUCTION = `RESPONSE FORMAT
Return ONLY a single JSON object conforming exactly to this JSON Schema. No prose, no explanation, no markdown code fences.

${JSON.stringify(AUDIT_RESPONSE_SCHEMA)}`;

export const TOOL_NAME = "audit_report";
const TOOL_DESCRIPTION = "Return the structured security audit report.";





function truncationError(maxTokens: number): Error {
  return new Error(
    `Report exceeded the ${maxTokens.toLocaleString()} output token limit and was truncated. ` +
      `Raise AUDIT_MAX_TOKENS or audit a smaller payload.`,
  );
}


const NEEDS_THINKING_DISABLED = [/^deepseek-v4/];

export function needsThinkingDisabled(model: string): boolean {
  return NEEDS_THINKING_DISABLED.some((p) => p.test(model));
}


const NO_FORCED_TOOL_CALL: RegExp[] = [/^qwen2\.5-coder/, /^qwen-max/];

export function supportsForcedToolCall(model: string): boolean {
  return !NO_FORCED_TOOL_CALL.some((p) => p.test(model));
}




export function looksTruncated(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return false;

  let depth = 0;
  let inString = false;
  let escaped = false;

  for (const ch of trimmed) {
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inString) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
      continue;
    }
    if (inString) continue;
    if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") depth--;
  }

  
  return inString || depth > 0;
}

function shapeError(message: string): Error & { status: number } {
  const err = new Error(message) as Error & {
    status: number;
    sentinelShapeFailure: boolean;
  };
  err.status = 400;
  
  
  
  err.sentinelShapeFailure = true;
  return err;
}


function escapeControlCharsInStrings(json: string): string {
  let out = "";
  let inString = false;
  let escaped = false;

  for (const ch of json) {
    if (escaped) {
      out += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inString) {
      out += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
      out += ch;
      continue;
    }

    const code = ch.charCodeAt(0);
    if (inString && code < 0x20) {
      out +=
        ch === "\n" ? "\\n" : ch === "\r" ? "\\r" : ch === "\t" ? "\\t"
        : `\\u${code.toString(16).padStart(4, "0")}`;
      continue;
    }

    out += ch;
  }

  return out;
}


function parseJsonReport(text: string): unknown {
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const body = (fenced ? fenced[1] : text).trim();
  const first = body.indexOf("{");
  const last = body.lastIndexOf("}");
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  if (first === -1 || last <= first)
    throw shapeError("Model returned no JSON report.");

  const candidate = body.slice(first, last + 1);

  try {
    return JSON.parse(candidate);
  } catch (err: any) {
    
    
    try {
      return JSON.parse(escapeControlCharsInStrings(candidate));
    } catch {
      
      
      
      
      
      
      
      
      
      
      
      
      
      throw shapeError(
        `Model returned a malformed report. The parser said: ${
          err?.message ?? "unknown parse error"
        }`,
      );
    }
  }
}




export async function runAudit(
  payload: string,
  model: string,
  maxTokens: number,

  sourceLabel?: string | null,

  // A bring-your-own-key tenant's own client, already constructed
  // (providers.ts's anthropicClientWith/qwenClientWith) by whoever
  // decrypted their key - this function never sees the key itself, only
  // a client already authenticated with it. Absent for every operator
  // and per-tenant-quota call, which is why it defaults to undefined
  // and every existing caller is unaffected.
  tenantClient?: Anthropic | OpenAI,
): Promise<AuditOutcome> {
  const userMessage = `Audit the following payload:\n\n${payload}`;
  const isQwen = providerFor(model) === "qwen";

  
  
  
  
  
  
  
  
  
  const ledger = newLedger();

  
  
  
  
  
  
  
  const rules = rulePackFor(sourceLabel);
  if (!rulePackEnabled()) {
    stepNotRun(ledger, "rules", "off", "RULEPACK=false");
  } else {
    const selected = selectRules({ sourceLabel });
    stepRan(ledger, "rules", selected.length, undefined, {
      ids: selected.map((r) => r.id),
      chars: rules.length,
    });
  }

  // tenantClient, when present, is ALREADY the right shape for isQwen -
  // callers only ever pass one constructed via the matching providers.ts
  // helper for this exact model's provider. Falling back to the shared
  // client is the operator/per-tenant-quota path, unchanged from before
  // this parameter existed.
  const client = tenantClient ?? (isQwen ? qwenClient() : anthropicClient());
  if (!client) {
    throw new Error(
      isQwen
        ? `No QWEN_API_KEY configured for model "${model}".`
        : `No ANTHROPIC_API_KEY configured for model "${model}".`,
    );
  }

  const toolCall = isQwen
    ? (m: string, mt: number, um: string, r?: string) =>
        qwenToolCall(client as OpenAI, m, mt, um, r)
    : (m: string, mt: number, um: string, r?: string) =>
        anthropicToolCall(client as Anthropic, m, mt, um, r);
  const jsonMode = isQwen
    ? (m: string, mt: number, um: string, r?: string) =>
        qwenJsonMode(client as OpenAI, m, mt, um, r)
    : (m: string, mt: number, um: string, r?: string) =>
        anthropicJsonMode(client as Anthropic, m, mt, um, r);

  let outcome: AuditOutcome;

  
  
  
  
  
  
  
  
  
  if (!supportsForcedToolCall(model)) {
    outcome = await jsonMode(model, maxTokens, userMessage, rules);
  } else {
    try {
      outcome = await toolCall(model, maxTokens, userMessage, rules);
    } catch (err: any) {
      const { kind, message } = classifyAuditError(err, model);
      if (!RECOVERABLE.includes(kind)) throw err;
      
      
      
      
      
      
      
      
      
      
      
      
      
      
      
      
      
      console.warn(
        `[Sentinel] ${model}: the forced tool call did not produce a usable ` +
          `report; retrying in JSON mode. ${message}`,
      );
      outcome = await jsonMode(model, maxTokens, userMessage, rules);
    }
  }

  
  
  
  
  
  
  
  
  
  stepRan(
    ledger,
    "model",
    Array.isArray((outcome.report as any)?.findings)
      ? (outcome.report as any).findings.length
      : 0,
    undefined,
    { model, route: outcome.path },
  );

  const secrets = await timeStep(
    ledger,
    "secret",
    (found: Finding[]) => found.length,
    async () => scanForSecrets(payload, { sourceLabel }),
    [],
  );

  
  
  
  
  let dependencies: Finding[] = [];
  if (!DEPENDENCY_SCAN) {
    stepNotRun(ledger, "dependency", "off", "DEPENDENCY_SCAN is not true");
  } else if (!sourceLabel) {
    stepNotRun(
      ledger,
      "dependency",
      "skipped",
      "no filename, so a lockfile cannot be recognised",
    );
  } else {
    dependencies = await timeStep(
      ledger,
      "dependency",
      (r: { findings: Finding[] }) => r.findings.length,
      () => scanDependencies(sourceLabel, payload),
      { findings: [] },
    ).then((r) => r.findings);
  }

  const deterministic = [...secrets, ...dependencies];

  
  
  
  
  
  const before = Array.isArray((outcome.report as any)?.findings)
    ? (outcome.report as any).findings.length
    : 0;
  const merged = merge(outcome.report, deterministic);
  const after = Array.isArray((merged as any)?.findings)
    ? (merged as any).findings.length
    : 0;

  stepRan(ledger, "merge", after, undefined, {
    modelFindings: before,
    deterministicFindings: deterministic.length,
    supersededByDeterministic: Math.max(0, before + deterministic.length - after),
  });

  return { ...outcome, ledger, report: merged };
}


function merge(report: unknown, secrets: Finding[]): unknown {
  if (!report || typeof report !== "object") return report;
  const result = report as AuditResult;

  if (secrets.length === 0) return result;

  
  
  
  const raw = new Set(
    secrets
      .map((s) => s.affectedCode?.split(/\*/)[0]?.trim())
      .filter((v): v is string => Boolean(v) && v!.length >= 4),
  );

  const modelFindings: Finding[] = (result.findings ?? []).filter((f) => {
    const code = f.affectedCode ?? "";
    return !Array.from(raw).some((prefix) => code.includes(prefix));
  });

  return {
    ...result,
    
    
    
    
    isSecure: false,
    Secure: false,
    
    
    findings: [...secrets, ...modelFindings],
  };
}




async function qwenToolCall(
  client: OpenAI,
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await client.chat.completions.create({
    model,
    max_tokens: maxTokens,
    messages: [
      { role: "system", content: SYSTEM_INSTRUCTION + rules },
      { role: "user", content: userMessage },
    ],
    tools: [
      {
        type: "function",
        function: {
          name: TOOL_NAME,
          description: TOOL_DESCRIPTION,
          parameters: AUDIT_RESPONSE_SCHEMA as any,
        },
      },
    ],
    
    tool_choice: { type: "function", function: { name: TOOL_NAME } },

    
    
    
    
    
    
    
    
    
    
    
    ...(needsThinkingDisabled(model) ? { enable_thinking: false } : {}),
  } as any);

  if (resp.choices[0]?.finish_reason === "length")
    throw truncationError(maxTokens);

  const call = resp.choices[0]?.message?.tool_calls?.[0];
  
  
  
  if (!call || call.type !== "function")
    throw shapeError("Model accepted the tool definition but returned no tool call.");

  let report;
  try {
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    const args: unknown = call.function.arguments;
    report =
      typeof args === "string" ? parseJsonReport(args) : (args as unknown);
    if (!report || typeof report !== "object")
      throw new Error("The tool arguments parsed, but not into an object.");
  } catch (parseErr: any) {
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    const raw = call.function.arguments;
    if (typeof raw === "string" && looksTruncated(raw))
      throw shapeError(
        `Model's report was cut off after ${raw.length.toLocaleString()} characters, ` +
          `which usually means the ${maxTokens.toLocaleString()} output token limit. ` +
          `Raise AUDIT_MAX_TOKENS or audit a smaller payload.`,
      );

    
    
    
    
    
    
    
    throw shapeError(parseErr?.message ?? "Model returned a malformed report.");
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
  client: OpenAI,
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await client.chat.completions.create({
    model,
    max_tokens: maxTokens,
    response_format: { type: "json_object" },
    messages: [
      {
        role: "system",
        content: `${SYSTEM_INSTRUCTION}${rules}\n\n${JSON_MODE_INSTRUCTION}`,
      },
      { role: "user", content: userMessage },
    ],
  });

  if (resp.choices[0]?.finish_reason === "length")
    throw truncationError(maxTokens);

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
  client: Anthropic,
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await client.messages.create({
    model,
    max_tokens: maxTokens,
    system: SYSTEM_INSTRUCTION + rules,
    messages: [{ role: "user", content: userMessage }],
    tools: [
      {
        name: TOOL_NAME,
        description: TOOL_DESCRIPTION,
        input_schema: AUDIT_RESPONSE_SCHEMA as any,
      },
    ],
    tool_choice: { type: "tool", name: TOOL_NAME },
  });

  if (resp.stop_reason === "max_tokens") throw truncationError(maxTokens);

  const block = resp.content.find((b) => b.type === "tool_use");
  if (!block || block.type !== "tool_use")
    throw shapeError("Model accepted the tool definition but returned no tool call.");

  return { report: block.input, usage: resp.usage, path: "tool" };
}

async function anthropicJsonMode(
  client: Anthropic,
  model: string,
  maxTokens: number,
  userMessage: string,
  rules = "",
): Promise<AuditOutcome> {
  const resp = await client.messages.create({
    model,
    max_tokens: maxTokens,
    system: `${SYSTEM_INSTRUCTION}${rules}\n\n${JSON_MODE_INSTRUCTION}`,
    messages: [{ role: "user", content: userMessage }],
  });

  if (resp.stop_reason === "max_tokens") throw truncationError(maxTokens);

  const text = resp.content
    .filter((b) => b.type === "text")
    .map((b: any) => b.text)
    .join("");
  return { report: parseJsonReport(text), usage: resp.usage, path: "json" };
}
