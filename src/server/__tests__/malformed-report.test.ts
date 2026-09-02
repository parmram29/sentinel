/**
 * A malformed tool call falls back to JSON mode (6.5).
 *
 * WHY THIS FILE EXISTS
 *   A real, paid evaluation run against qwen-plus died on the sixth file of
 *   twenty-five:
 *
 *       Error: Model returned a malformed report.
 *           at qwenToolCall (src/server/06-ai/audit.ts:281)
 *
 *   The process exited with a stack trace. No score, no partial result, and
 *   the five files already audited had been paid for and thrown away.
 *
 *   The cause was an inconsistency two lines apart. "The model returned no
 *   tool call" threw shapeError, classified as 'request', and retried in JSON
 *   mode. "The model returned a tool call whose arguments will not parse"
 *   threw a plain Error with no status, so it classified as 'unknown' and
 *   propagated. Both mean the model produced the wrong SHAPE, and the
 *   JSON-mode fallback exists for precisely that.
 *
 *   errors.test.ts pins the classification. This pins the BEHAVIOUR, which is
 *   the part that actually cost money: the classification could be right
 *   while the fallback still failed to fire.
 *
 * WHY A REAL HTTP SERVER
 *   The same reason audit-e2e uses one. A hand-stubbed client tests the stub.
 *   This speaks the OpenAI wire format over a socket, so the provider SDK,
 *   its error shapes and the retry all run for real.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const REPORT = {
  findings: [
    {
      finding: "Password compared with a plain equality check.",
      domain: "Authentication",
      severity: "High",
      remediation: "Use a constant-time comparison.",
    },
  ],
  seniorDeveloperTips: [],
};

let provider: Server;
let toolCalls = 0;
let jsonCalls = 0;

/**
 * What the forced tool call returns. Each is a real shape a gateway has been
 * seen to produce, not an invented one.
 */
type Mode = "fenced" | "prose" | "object" | "truncated" | "clean";
let mode: Mode = "truncated";

function argumentsFor(): unknown {
  const json = JSON.stringify(REPORT);
  switch (mode) {
    // The two that were costing a second billed call each: the fallback
    // parsed both of these happily, the tool path did not.
    case "fenced":
      return "```json\n" + json + "\n```";
    case "prose":
      return `Here is the audit:\n${json}\nLet me know if you need more.`;
    // Some gateways hand back arguments already decoded.
    case "object":
      return REPORT;
    // Genuinely unrecoverable: starts valid, stops.
    case "truncated":
      return json.slice(0, 40);
    case "clean":
    default:
      return json;
  }
}

beforeAll(async () => {
  const mock = express();
  mock.use(express.json({ limit: "10mb" }));

  mock.post("/v1/chat/completions", (req, res) => {
    // JSON mode is the request WITHOUT a tools array. That is what the
    // fallback sends, so it is how the mock tells the two paths apart.
    const isJsonMode = !req.body?.tools;

    if (isJsonMode) {
      jsonCalls++;
      return res.json({
        choices: [
          {
            finish_reason: "stop",
            message: { role: "assistant", content: JSON.stringify(REPORT) },
          },
        ],
        usage: { prompt_tokens: 1000, completion_tokens: 300 },
      });
    }

    toolCalls++;
    return res.json({
      choices: [
        {
          finish_reason: "tool_calls",
          message: {
            role: "assistant",
            content: null,
            tool_calls: [
              {
                id: "call_1",
                type: "function",
                function: {
                  name: "report_audit",
                  // The shape under test. Each mode is one a gateway has
                  // actually been seen to produce, rather than a random
                  // token that would fail for some unrelated reason.
                  arguments: argumentsFor(),
                },
              },
            ],
          },
        },
      ],
      usage: { prompt_tokens: 1200, completion_tokens: 400 },
    });
  });

  provider = mock.listen(0, "127.0.0.1");
  await new Promise((r) => provider.once("listening", r));
  const port = (provider.address() as AddressInfo).port;

  process.env.AI_PROVIDER = "qwen";
  process.env.QWEN_API_KEY = "mock";
  process.env.QWEN_BASE_URL = `http://127.0.0.1:${port}/v1`;
  process.env.AUDIT_MODEL = "qwen-plus";
  process.env.MODEL_LADDER = "qwen-flash,qwen-plus";

  const { resetProviders } = await import("../06-ai/providers.js");
  resetProviders();
});

afterAll(async () => {
  await new Promise((r) => provider.close(r));
});

describe("6.5 unparseable tool arguments are recovered, not fatal", () => {
  it("retries in JSON mode and returns a usable report", async () => {
    toolCalls = 0;
    jsonCalls = 0;
    mode = "truncated";

    const { runAudit } = await import("../06-ai/audit.js");
    const outcome = await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");

    // The whole point: this used to throw.
    const report = outcome.report as { findings?: unknown[] };
    expect(report.findings).toHaveLength(1);

    // And it got there the intended way, rather than the tool call somehow
    // succeeding. Both counters matter: one proves the bad path ran, the
    // other proves the fallback did.
    expect(toolCalls).toBe(1);
    expect(jsonCalls).toBe(1);
    expect(outcome.path).toBe("json");
  });

  it.each(["fenced", "prose", "object"] as const)(
    "parses %s arguments on the first call, with no second call",
    async (shape) => {
      // THE EXPENSIVE BUG.
      //   The JSON-mode fallback has always stripped a fence, ignored
      //   surrounding prose, and taken the outermost object. The tool path
      //   used bare JSON.parse, so the SAME text failed there and then
      //   parsed fine on the retry.
      //
      //   On a real 100-file run that fired on roughly every other file, and
      //   each fallback is a second billed call. Asserting jsonCalls === 0 is
      //   asserting the run costs what it should.
      toolCalls = 0;
      jsonCalls = 0;
      mode = shape;

      const { runAudit } = await import("../06-ai/audit.js");
      const outcome = await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");

      const report = outcome.report as { findings?: unknown[] };
      expect(report.findings).toHaveLength(1);
      expect(toolCalls).toBe(1);
      expect(jsonCalls).toBe(0);
      expect(outcome.path).toBe("tool");
    },
  );

  it("does not use the fallback when the tool call is fine", async () => {
    // The fix must not turn the fallback into the normal route. A silent
    // extra call per audit would double the cost of every run.
    toolCalls = 0;
    jsonCalls = 0;
    mode = "clean";

    const { runAudit } = await import("../06-ai/audit.js");
    const outcome = await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");

    expect(toolCalls).toBe(1);
    expect(jsonCalls).toBe(0);
    expect(outcome.path).toBe("tool");
  });
});

describe("6.5 a model that refuses forced tool calls skips straight to JSON", () => {
  it("makes ONE call for deepseek, not two", async () => {
    // THE COST BUG THIS PREVENTS.
    //   doctor found it against the real provider before a run was paid for:
    //
    //     <400> The tool_choice parameter does not support being set to
    //     required or object in thinking mode
    //
    //   The fallback caught it and the audit succeeded, so nothing looked
    //   broken. What it cost was invisible: every audit made two billed calls
    //   instead of one, because the first could never succeed.
    //
    //   jsonCalls === 1 with toolCalls === 0 is the whole assertion. Checking
    //   only that the audit succeeded would pass either way.
    toolCalls = 0;
    jsonCalls = 0;
    mode = "clean";

    const { runAudit } = await import("../06-ai/audit.js");
    const outcome = await runAudit("const a = 1;", "deepseek-v4-pro", 2000, "a.ts");

    expect(toolCalls).toBe(0);
    expect(jsonCalls).toBe(1);
    expect(outcome.path).toBe("json");
    expect((outcome.report as { findings?: unknown[] }).findings).toHaveLength(1);
  });

  it("still tries the tool call for models that accept one", async () => {
    // The skip must stay narrow. Applying it too widely would give up the
    // forced schema for every model, which is the guarantee the tool path
    // exists to provide.
    toolCalls = 0;
    jsonCalls = 0;
    mode = "clean";

    const { runAudit } = await import("../06-ai/audit.js");
    await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");

    expect(toolCalls).toBe(1);
    expect(jsonCalls).toBe(0);
  });

  it("names which models refuse, so the list is checkable", async () => {
    const { supportsForcedToolCall } = await import("../06-ai/audit.js");
    expect(supportsForcedToolCall("deepseek-v4-pro")).toBe(false);
    expect(supportsForcedToolCall("deepseek-v4-flash-0731")).toBe(false);
    expect(supportsForcedToolCall("qwen-plus")).toBe(true);
    expect(supportsForcedToolCall("claude-opus-4-6")).toBe(true);
  });
});
