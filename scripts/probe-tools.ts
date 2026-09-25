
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
  
  meaning: string;
  body: Record<string, unknown>;
  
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
