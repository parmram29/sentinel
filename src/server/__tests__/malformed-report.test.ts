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
 * The last request body of each kind, so a test can assert on what was SENT
 * and not only on what came back. enable_thinking has no visible effect on a
 * mock's reply, so a test that only checked the report would pass whether the
 * parameter was sent or not.
 */
let lastToolBody: any = null;
let lastJsonBody: any = null;

/**
 * What the forced tool call returns. Each is a real shape a gateway has been
 * seen to produce, not an invented one.
 */
type Mode = "fenced" | "prose" | "object" | "truncated" | "rawNewlines" | "clean";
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
    // Illegal JSON, and the shape a model produces whenever it quotes code:
    // the newlines inside the string are raw rather than escaped.
    case "rawNewlines":
      return JSON.stringify({
        findings: [
          {
            ...REPORT.findings[0],
            affectedCode: "PLACEHOLDER",
          },
        ],
        seniorDeveloperTips: [],
      }).replace('"PLACEHOLDER"', '"if (a == b) {\n  login();\n}"');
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
      lastJsonBody = req.body;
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
    lastToolBody = req.body;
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

describe("6.5 a model that refuses forced tool calls while reasoning", () => {
  it("keeps the forced schema for deepseek by switching thinking off", async () => {
    // THIS TEST USED TO ASSERT THE OPPOSITE, and the reversal is the point.
    //
    //   It read: toolCalls === 0, jsonCalls === 1, path 'json'. deepseek was
    //   treated as a model without tools and sent straight to JSON mode,
    //   because of this:
    //
    //     <400> The tool_choice parameter does not support being set to
    //     required or object IN THINKING MODE
    //
    //   Those last three words were skipped. That error is two features
    //   conflicting, not a missing one, and nothing in the codebase was
    //   sending enable_thinking, so the vendor's default was quietly settling
    //   it. `npm run probe` asked the provider and the forced call succeeds
    //   with reasoning off.
    //
    //   WHAT THE OLD BEHAVIOUR COST: the provider-enforced schema, and with
    //   it 5 of 100 files on a paid evaluation returning output that would
    //   not parse. Skipping a doomed call saved money; it also gave up the
    //   guarantee the tool path exists for, and only one of those was
    //   noticed at the time.
    toolCalls = 0;
    jsonCalls = 0;
    mode = "clean";

    const { runAudit } = await import("../06-ai/audit.js");
    const outcome = await runAudit("const a = 1;", "deepseek-v4-pro", 2000, "a.ts");

    expect(toolCalls).toBe(1);
    expect(jsonCalls).toBe(0);
    expect(outcome.path).toBe("tool");
    expect((outcome.report as { findings?: unknown[] }).findings).toHaveLength(1);
  });

  it("sends enable_thinking only to the models that need it", async () => {
    // The parameter is a DashScope extension, not part of the OpenAI API.
    // Sending it to a provider that has never heard of it is a good way to
    // earn a 400 from a model that was working, so this pins the narrowness
    // rather than only the presence.
    toolCalls = 0;
    lastToolBody = null;
    mode = "clean";

    const { runAudit } = await import("../06-ai/audit.js");
    await runAudit("const a = 1;", "deepseek-v4-pro", 2000, "a.ts");
    expect(lastToolBody?.enable_thinking).toBe(false);

    await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");
    expect(lastToolBody).not.toHaveProperty("enable_thinking");
    expect(toolCalls).toBe(2);
  });

  it("names which models need it, so the list is checkable", async () => {
    const { needsThinkingDisabled, supportsForcedToolCall } = await import(
      "../06-ai/audit.js"
    );

    expect(needsThinkingDisabled("deepseek-v4-pro")).toBe(true);
    expect(needsThinkingDisabled("deepseek-v4-flash-0731")).toBe(true);
    expect(needsThinkingDisabled("qwen-plus")).toBe(false);
    expect(needsThinkingDisabled("claude-opus-4-6")).toBe(false);

    // The escape hatch earns its keep: some models reject or mishandle a forced
    // tool_choice for a reason that thinking-off does not fix, so they skip the
    // wasted first call and go straight to JSON mode. qwen2.5-coder:* (Ollama,
    // answers in prose) and qwen-max (DashScope gateway returns valid JSON plus
    // trailing content, unparseable on every audit) are the two that do.
    expect(supportsForcedToolCall("qwen-max")).toBe(false);
    expect(supportsForcedToolCall("qwen2.5-coder:7b")).toBe(false);
    // These honour the forced call and keep the one-call tool path.
    expect(supportsForcedToolCall("deepseek-v4-pro")).toBe(true);
    expect(supportsForcedToolCall("qwen-plus")).toBe(true);
    expect(supportsForcedToolCall("qwen-flash")).toBe(true);
  });
});

describe("6.5 a report that quotes multi-line code still parses", () => {
  it("repairs raw newlines inside string literals", async () => {
    // THE FAILURE THIS EXISTS FOR, and it is not an edge case.
    //
    //   JSON forbids an unescaped character below 0x20 inside a string: a
    //   literal newline must be written \n. Models mostly comply, until they
    //   are quoting somebody's source code, at which point they paste the
    //   lines as they found them.
    //
    //   Every finding carries an affectedCode field, so QUOTING MULTI-LINE
    //   CODE IS THE JOB. The single most likely thing to break the JSON is
    //   the thing the schema asks for on every finding.
    //
    //   Diagnosed only after the parser's own message was finally allowed
    //   out of the catch block. Before that it read "malformed report", and
    //   a real debugging session went after truncation instead, raising a
    //   token ceiling twice for a fault that had nothing to do with tokens.
    toolCalls = 0;
    jsonCalls = 0;
    mode = "rawNewlines";

    const { runAudit } = await import("../06-ai/audit.js");
    const outcome = await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");

    const report = outcome.report as {
      findings?: Array<{ affectedCode?: string }>;
    };
    expect(report.findings).toHaveLength(1);

    // Repaired, not mangled: the newline survives as a real newline in the
    // decoded value. A repair that silently dropped it would "pass" here
    // while corrupting every quoted snippet in the product.
    expect(report.findings?.[0]?.affectedCode).toBe(
      "if (a == b) {\n  login();\n}",
    );

    // And it cost ONE call. Recovering in the tool path is the whole point;
    // falling back would have billed twice for text that was always usable.
    expect(toolCalls).toBe(1);
    expect(jsonCalls).toBe(0);
    expect(outcome.path).toBe("tool");
  });
});

describe("6.5 a cut-off report is named as one, not called malformed", () => {
  it("tells the operator the token limit is the likely cause", async () => {
    // FROM A REAL PRODUCTION LOG, on a 49KB payload routed to
    // deepseek-v4-pro:
    //
    //   deepseek-v4-pro rejected the forced tool call; retrying in JSON
    //   mode. Sentinel could not read the response: Model returned a
    //   malformed report.
    //
    // "Malformed" reads as the model producing nonsense, and the action for
    // nonsense is to retry or switch models. The actual cause was a report
    // cut off at the output token ceiling, where the action is to raise
    // AUDIT_MAX_TOKENS. The message pointed away from the fix.
    toolCalls = 0;
    jsonCalls = 0;
    mode = "truncated";

    const warnings: string[] = [];
    const realWarn = console.warn;
    console.warn = (...args: unknown[]) => warnings.push(args.join(" "));

    try {
      const { runAudit } = await import("../06-ai/audit.js");
      await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");
    } finally {
      console.warn = realWarn;
    }

    const warned = warnings.join("\n");
    expect(warned).toContain("cut off");
    expect(warned).toContain("AUDIT_MAX_TOKENS");

    // The claim that was flatly untrue: the provider accepted this call.
    expect(warned).not.toContain("rejected");

    // And it still recovers. A better message must not cost the fallback.
    expect(jsonCalls).toBe(1);
  });

  it("does not blame the token limit for output that is merely wrong", async () => {
    // The dangerous half of the above. Telling somebody to raise a ceiling
    // that is not the cause wastes their time and their money, so gibberish
    // that happens to fail parsing must NOT be reported as truncation.
    const { looksTruncated } = await import("../06-ai/audit.js");

    expect(looksTruncated('{"findings":[{"finding":"SQL inj')).toBe(true);
    expect(looksTruncated('{"a":"unclosed string')).toBe(true);

    expect(looksTruncated('{"findings":[]}')).toBe(false);
    expect(looksTruncated("not json at all")).toBe(false);
    expect(looksTruncated('{"a":1} trailing rubbish')).toBe(false);

    // Braces and quotes INSIDE strings must not be counted, or any report
    // quoting code would look unbalanced. Audit reports quote code by
    // definition, so this is the common case, not an edge one.
    expect(looksTruncated('{"a":"}"}')).toBe(false);
    expect(looksTruncated('{"a":"he said \\"hi\\" ok"}')).toBe(false);
  });
});

describe("6.5 JSON mode says the word the gateway requires", () => {
  it("puts 'json' in the messages, because the provider rejects it otherwise", async () => {
    // FOUND BY A PROBE THAT WAS ITSELF WRONG, WHICH IS WHY IT IS PINNED HERE.
    //
    //   npm run probe sent a JSON-mode request with a short system prompt and
    //   got back:
    //
    //     <400> 'messages' must contain the word 'json' in some form, to use
    //     'response_format' of type 'json_object'
    //
    //   That read as a live bug in the audit path. It was not: jsonMode()
    //   appends JSON_MODE_INSTRUCTION, which opens "Return ONLY a single JSON
    //   object", so production has always satisfied the rule by accident of
    //   wording.
    //
    //   BY ACCIDENT OF WORDING IS THE PROBLEM. Anybody rewording that
    //   instruction without the literal word "json" would break every
    //   fallback audit against this gateway, and the failure would appear as
    //   a 400 about response_format rather than as a prompt edit. So the
    //   dependency is now asserted rather than assumed.
    toolCalls = 0;
    jsonCalls = 0;
    lastJsonBody = null;
    mode = "clean";

    const { runAudit } = await import("../06-ai/audit.js");
    // A model with no forced tool call available takes the JSON path. Forcing
    // the failure with a truncated tool call keeps this independent of which
    // models happen to be listed above.
    mode = "truncated";
    await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");

    expect(jsonCalls).toBe(1);
    const sent = JSON.stringify(lastJsonBody?.messages ?? []).toLowerCase();
    expect(sent).toContain("json");
  });
});
