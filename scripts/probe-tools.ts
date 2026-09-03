/**
 * ===========================================================================
 *  npm run probe - find out WHICH request shape a model will accept
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    deepseek-v4 refuses a forced tool call with this, and the wording is
 *    the whole clue:
 *
 *      <400> InternalError.Algo.InvalidParameter: The tool_choice parameter
 *      does not support being set to required or object IN THINKING MODE
 *
 *    That is not "this model has no tools". It is "these two features are
 *    mutually exclusive on this gateway". The model has tools; it has
 *    thinking mode on; and the gateway will not let a forced tool_choice sit
 *    beside it. Reading the sentence carefully turns a dead end into a
 *    question with three candidate answers.
 *
 *    NO_FORCED_TOOL_CALL in 06-ai/audit.ts currently answers it by giving
 *    up: deepseek skips the tool path and goes straight to JSON mode. That
 *    is correct and cheap - it stopped paying for a call guaranteed to fail
 *    - but it is a workaround, and it costs the provider-enforced schema.
 *    The measured price of losing that schema was 5 of 100 files returning
 *    output that would not parse.
 *
 *    So: is the schema recoverable? This asks the provider rather than
 *    guessing, in four requests costing a fraction of a cent.
 *
 *  WHY IT IS A SCRIPT AND NOT A UNIT TEST
 *    The answer lives on the vendor's side and changes when they change it.
 *    A test would either mock the gateway - proving nothing about the real
 *    one - or need a paid key in CI. This is a thing you run when a model
 *    changes, like `npm run models`, and it prints what to do next.
 *
 *  USAGE
 *    npm run probe                      the configured AUDIT_MODEL
 *    npm run probe -- --model qwen-plus
 *
 *  EDIT THIS FILE WHEN
 *    - a provider adds another way to switch reasoning off (add a shape)
 */
import OpenAI from "openai";
import { AUDIT_RESPONSE_SCHEMA } from "../src/constants.js";
import {
  OPERATOR_MODEL,
  qwenBaseUrl,
  withRegion,
} from "../src/server/01-config/models.js";
import { TOOL_NAME } from "../src/server/06-ai/audit.js";

function argStr(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

/** Small on purpose. This measures whether a request is ACCEPTED, not quality. */
const SAMPLE = 'const password = "hunter2";';
const MAX_TOKENS = 512;

const TOOL = {
  type: "function" as const,
  function: {
    name: TOOL_NAME,
    description: "Return the structured security audit report.",
    parameters: AUDIT_RESPONSE_SCHEMA as any,
  },
};

interface Shape {
  name: string;
  /** What it would mean if this one worked. */
  meaning: string;
  body: Record<string, unknown>;
  /** Overrides the default system prompt, where the shape needs a specific one. */
  system?: string;
}

const SHAPES: Shape[] = [
  {
    name: "forced tool call",
    meaning:
      "Nothing is wrong. Remove this model from NO_FORCED_TOOL_CALL and the\n" +
      "     schema comes back for free.",
    body: { tools: [TOOL], tool_choice: { type: "function", function: { name: TOOL_NAME } } },
  },
  {
    name: "forced tool call, thinking off",
    meaning:
      "THE FIX. The two features conflict, and reasoning is the one that can\n" +
      "     be switched off. Send enable_thinking:false on the tool path and the\n" +
      "     provider enforces the schema again. Re-measure before believing the\n" +
      "     precision is unchanged: thinking off is a different model.",
    body: {
      tools: [TOOL],
      tool_choice: { type: "function", function: { name: TOOL_NAME } },
      // A DashScope extension to the OpenAI-compatible body, not part of the
      // OpenAI API, which is why it is cast past the SDK's types rather than
      // added to them.
      enable_thinking: false,
    },
  },
  {
    name: "optional tool call",
    meaning:
      "A partial recovery. The model MAY use the schema and may answer in\n" +
      "     prose instead, so runAudit's existing fallback still has to be there.\n" +
      "     Worth having only if the forced shapes both fail: a schema offered is\n" +
      "     better than no schema, and it costs nothing extra to offer.",
    body: { tools: [TOOL], tool_choice: "auto" },
  },
  {
    name: "JSON mode (the old fallback)",
    meaning:
      "The control. If this is the only one that passes, the JSON-mode\n" +
      "     fallback is not a workaround, it is the answer, and the parse-failure\n" +
      "     rate is the honest cost of this model.",
    body: { response_format: { type: "json_object" } },
    // THE FIRST VERSION OF THIS SHAPE FAILED, AND THE PROBE WAS WRONG, NOT
    // THE SERVER.
    //
    //   <400> 'messages' must contain the word 'json' in some form, to use
    //   'response_format' of type 'json_object'
    //
    //   That looked like a live bug in the audit path until the actual
    //   request was checked: jsonMode() appends JSON_MODE_INSTRUCTION, which
    //   says "Return ONLY a single JSON object", so production has always
    //   satisfied the rule. The probe used a shorter system prompt and
    //   tripped a requirement production never meets.
    //
    //   A control that does not send what production sends is not a control.
    //   It nearly produced a confident report of a bug that did not exist,
    //   which would have been worse than finding nothing.
    system:
      "You are a security auditor. Return ONLY a single JSON object " +
      "describing what you find. No prose, no markdown fences.",
  },
];

async function main() {
  const model = withRegion(argStr("--model") ?? OPERATOR_MODEL);
  const key = process.env.QWEN_API_KEY;

  if (!key) {
    console.log(`\n  Set QWEN_API_KEY in .env first.\n`);
    process.exit(1);
  }

  const client = new OpenAI({ apiKey: key, baseURL: qwenBaseUrl() });

  console.log(`\n  Probing ${model} at ${qwenBaseUrl()}`);
  console.log(`  Four small requests. Cost is a fraction of a cent.\n`);

  const passed: Shape[] = [];

  for (const shape of SHAPES) {
    process.stdout.write(`  ${shape.name.padEnd(34)}`);
    try {
      const resp: any = await client.chat.completions.create({
        model,
        max_tokens: MAX_TOKENS,
        messages: [
          {
            role: "system",
            content:
              shape.system ??
              "You are a security auditor. Report findings in the required structure.",
          },
          { role: "user", content: SAMPLE },
        ],
        ...shape.body,
      } as any);

      // ACCEPTED IS NOT THE SAME AS OBEYED, and conflating them is how a
      // gateway that quietly ignores tool_choice gets mistaken for one that
      // honours it. A shape only counts if the reply came back in it.
      const call = resp.choices?.[0]?.message?.tool_calls?.[0];
      const content = resp.choices?.[0]?.message?.content;
      const wantsTool = Boolean((shape.body as any).tools);

      if (wantsTool && !call) {
        console.log("accepted, but answered in prose - no tool call");
        continue;
      }

      if (!wantsTool && !content) {
        console.log("accepted, but returned no content");
        continue;
      }

      const usage = resp.usage;
      console.log(
        `OK   ${usage ? `${usage.prompt_tokens} in / ${usage.completion_tokens} out` : ""}`,
      );
      passed.push(shape);
    } catch (err: any) {
      // The provider's own sentence, not a paraphrase. The wording is what
      // told us thinking mode was the conflict in the first place.
      const detail = err?.error?.message ?? err?.message ?? String(err);
      console.log(`${err?.status ?? "failed"} ${detail.slice(0, 120)}`);
    }
  }

  console.log();

  if (passed.length === 0) {
    console.log(
      `  Nothing worked, which means the problem is not the request shape.\n` +
        `  Check the key and the model name with: npm run models\n`,
    );
    return;
  }

  const best = passed[0];
  console.log(`  BEST SHAPE THIS MODEL ACCEPTS: ${best.name}\n`);
  console.log(`     ${best.meaning}\n`);

  if (best.name.startsWith("forced")) {
    console.log(
      `  Either way, RE-MEASURE before trusting the numbers:\n` +
        `    npm run evaluate -- --model\n\n` +
        `  DETECTOR_EVIDENCE in src/lib/risk.ts describes a model measured in\n` +
        `  JSON mode. A schema-enforced run is a different measurement, and the\n` +
        `  5 files that failed to parse should come back.\n`,
    );
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
