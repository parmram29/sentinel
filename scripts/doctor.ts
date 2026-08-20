/**
 * Preflight check: `npm run doctor`
 *
 * Answers "why isn't this working" without reading server logs. Checks the
 * environment the server will actually see, then makes one real call to the
 * configured provider using the same request shape the audit uses — a forced
 * function call. A provider can accept plain chat and still reject that, so
 * testing anything simpler would pass while the app keeps failing.
 *
 * Never prints a secret: keys are shown masked, only to confirm which one is
 * loaded.
 */
import "dotenv/config";
import Anthropic from "@anthropic-ai/sdk";
import OpenAI from "openai";

const ok = (m: string) => console.log(`  \x1b[32m✓\x1b[0m ${m}`);
const bad = (m: string) => console.log(`  \x1b[31m✗\x1b[0m ${m}`);
const warn = (m: string) => console.log(`  \x1b[33m•\x1b[0m ${m}`);
const head = (m: string) => console.log(`\n\x1b[1m${m}\x1b[0m`);

/** Enough of a key to identify it, never enough to use it. */
function mask(v: string): string {
  if (v.length <= 12) return "*".repeat(v.length);
  return `${v.slice(0, 6)}…${v.slice(-4)}`;
}

let failures = 0;
const fail = (m: string) => {
  bad(m);
  failures++;
};

// ---------------------------------------------------------------
head("Environment");

const provider = process.env.AI_PROVIDER ?? "anthropic";
if (!["anthropic", "qwen"].includes(provider))
  fail(`AI_PROVIDER is "${provider}" — must be "anthropic" or "qwen"`);
else ok(`AI_PROVIDER            ${provider}`);

for (const key of ["SUPABASE_URL", "SUPABASE_SERVICE_ROLE_KEY"]) {
  const v = process.env[key];
  if (!v) fail(`${key.padEnd(21)} missing — the server will not start`);
  else ok(`${key.padEnd(21)} ${key.includes("KEY") ? mask(v) : v}`);
}

const providerKeyName =
  provider === "qwen" ? "QWEN_API_KEY" : "ANTHROPIC_API_KEY";
const providerKey = process.env[providerKeyName];
if (!providerKey)
  fail(`${providerKeyName.padEnd(21)} missing — required for AI_PROVIDER=${provider}`);
else ok(`${providerKeyName.padEnd(21)} ${mask(providerKey)}`);

const operators = (process.env.ALLOWED_OPERATORS ?? "")
  .split(",")
  .map((e) => e.trim())
  .filter(Boolean);
const publicDemo = process.env.PUBLIC_DEMO === "true";

if (operators.length) ok(`ALLOWED_OPERATORS     ${operators.join(", ")}`);
else if (publicDemo)
  warn("ALLOWED_OPERATORS     empty — anyone can use the demo, nobody gets operator access");
else
  fail(
    "ALLOWED_OPERATORS     empty and PUBLIC_DEMO is off — every request will be denied",
  );

ok(`PUBLIC_DEMO           ${publicDemo ? "on" : "off (login required)"}`);

// ---------------------------------------------------------------
head("Provider");

const AUDIT_TOOL = {
  name: "ping",
  description: "Reply that you are reachable.",
  schema: {
    type: "object" as const,
    properties: { status: { type: "string" } },
    required: ["status"],
    additionalProperties: false,
  },
};

async function checkQwen(apiKey: string) {
  const baseURL =
    process.env.QWEN_BASE_URL ??
    "https://dashscope-intl.aliyuncs.com/compatible-mode/v1";
  const region = /dashscope-us\./.test(baseURL)
    ? "US (Virginia)"
    : /dashscope-intl\./.test(baseURL)
      ? "Singapore / International"
      : "Beijing / China";
  const model = process.env.PUBLIC_MODEL ?? (region.startsWith("US") ? "qwen-flash-us" : "qwen-flash");

  console.log(`  region  ${region}`);
  console.log(`  model   ${model}`);
  console.log(`  calling ${baseURL} …`);

  const client = new OpenAI({ apiKey, baseURL });
  const t0 = Date.now();
  const resp = await client.chat.completions.create({
    model,
    max_tokens: 100,
    messages: [{ role: "user", content: "Reply using the ping tool." }],
    tools: [
      {
        type: "function",
        function: {
          name: AUDIT_TOOL.name,
          description: AUDIT_TOOL.description,
          parameters: AUDIT_TOOL.schema as any,
        },
      },
    ],
    tool_choice: { type: "function", function: { name: AUDIT_TOOL.name } },
  });
  const call = resp.choices[0]?.message?.tool_calls?.[0];
  if (!call) throw new Error("Model replied but returned no tool call.");
  JSON.parse((call as any).function.arguments);
  ok(`forced function call succeeded in ${Date.now() - t0}ms`);
}

async function checkAnthropic(apiKey: string) {
  const model = process.env.PUBLIC_MODEL ?? "claude-haiku-4-5";
  console.log(`  model   ${model}`);
  console.log(`  calling api.anthropic.com …`);

  const client = new Anthropic({ apiKey });
  const t0 = Date.now();
  const resp = await client.messages.create({
    model,
    max_tokens: 100,
    messages: [{ role: "user", content: "Reply using the ping tool." }],
    tools: [
      {
        name: AUDIT_TOOL.name,
        description: AUDIT_TOOL.description,
        input_schema: AUDIT_TOOL.schema as any,
      },
    ],
    tool_choice: { type: "tool", name: AUDIT_TOOL.name },
  });
  if (!resp.content.some((b) => b.type === "tool_use"))
    throw new Error("Model replied but returned no tool call.");
  ok(`forced function call succeeded in ${Date.now() - t0}ms`);
}

/** Turns a provider error into the specific thing to go change. */
function explain(err: any): string[] {
  const status = err?.status ?? err?.statusCode;
  const msg = String(err?.message ?? err);

  if (status === 401 || /invalid.?api.?key|InvalidApiKey|authentication/i.test(msg))
    return provider === "qwen"
      ? [
          "The key was rejected.",
          "Most often this means the key belongs to a different region than QWEN_BASE_URL.",
          "A Singapore key only works against the Singapore endpoint.",
          "Check the region selector in the Model Studio console matches your base URL.",
        ]
      : ["The key was rejected. Check ANTHROPIC_API_KEY at console.anthropic.com."];

  if (status === 404 || /model.*not.*(found|exist)|InvalidParameter.*model/i.test(msg))
    return [
      "The model name was not recognised for this endpoint.",
      "The US (Virginia) region requires \"-us\" suffixed names, e.g. qwen-flash-us.",
      "Set PUBLIC_MODEL/AUDIT_MODEL, or point QWEN_BASE_URL at the matching region.",
    ];

  if (status === 429 || /rate.?limit|quota|Throttling/i.test(msg))
    return ["Rate limited or out of quota. Check your provider account's usage."];

  if (/ENOTFOUND|ECONNREFUSED|ETIMEDOUT|Connection error|fetch failed/i.test(msg))
    return [
      "Could not reach the provider at all — a network or DNS problem, not a key problem.",
      "Check connectivity, and any VPN or proxy.",
    ];

  if (/tool|function|schema/i.test(msg))
    return [
      "The provider rejected the function-call request shape.",
      "The audit depends on forced function calling; this model may not support it.",
      "Try a different model via PUBLIC_MODEL.",
    ];

  return ["Unrecognised error — the raw message above is the best clue."];
}

async function main() {
  if (!providerKey) {
    bad(`skipped — ${providerKeyName} is not set`);
  } else {
    try {
      if (provider === "qwen") await checkQwen(providerKey);
      else await checkAnthropic(providerKey);
    } catch (err: any) {
      failures++;
      const status = err?.status ?? err?.statusCode;
      bad(`call failed${status ? ` (HTTP ${status})` : ""}: ${err?.message ?? err}`);
      console.log("");
      for (const line of explain(err)) console.log(`      ${line}`);
    }
  }

  head("Result");
  if (failures === 0) {
    ok("Everything checks out — start the server with: npm start");
    process.exit(0);
  }
  bad(`${failures} problem${failures === 1 ? "" : "s"} above. Fix in .env, then re-run: npm run doctor`);
  console.log(
    "\n  Note: .env must be in the project root. Editing .env.example has no effect.\n",
  );
  process.exit(1);
}

main();
