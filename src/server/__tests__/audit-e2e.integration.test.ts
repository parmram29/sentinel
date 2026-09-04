/**
 * End-to-end test of the audit route (server section 7.1).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * WHY A MOCK PROVIDER RATHER THAN A MOCKED runAudit
 *   Mocking runAudit would skip the two things most worth testing: that the
 *   provider's response really is parsed into rows, and that the budget is
 *   really held before the call and charged after it. A mock HTTP provider
 *   exercises the whole path and costs nothing.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";
import { periodLabel } from "../06-ai/budget-store.js";
import { TOOL_NAME } from "../06-ai/audit.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let provider: Server;
let app: Server;
let base: string;
let callCount = 0;

const REPORT = {
  isSecure: false,
  Secure: false,
  findings: [
    {
      severity: "CRITICAL",
      domain: "injection",
      finding: "String-concatenated SQL",
      remediation: "Use a parameterised query",
      affectedCode: 'db.query("SELECT * FROM u WHERE e=" + email)',
      detailedSteps: ["Replace with $1 placeholders"],
    },
    {
      severity: "LOW",
      domain: "logging",
      finding: "Failed logins are not logged",
      remediation: "Emit an event on failure",
    },
  ],
  seniorDeveloperTips: [],
  managementSummary: {
    complianceStatus: "NON_COMPLIANT",
    legalJurisdiction: "n/a",
    executiveActionRequired: "Fix the injection",
    auditTrailId: "mock-trail",
  },
};

beforeAll(async () => {
  if (!live) return;

  // A mock OpenAI-compatible provider that always returns a forced tool call.
  const mock = express();
  mock.use(express.json({ limit: "10mb" }));
  mock.post("/v1/chat/completions", (_req, res) => {
    callCount++;
    // The exact shape an OpenAI-compatible gateway returns for a forced tool
    // call. The first version of this mock omitted `type: "function"`, and
    // the parser correctly rejected it as "no tool call" - a reminder that a
    // mock which does not match the real contract tests nothing.
    res.json({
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
                  name: TOOL_NAME,
                  arguments: JSON.stringify(REPORT),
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

  // Set BEFORE importing anything that reads it at module load.
  process.env.AI_PROVIDER = "qwen";
  process.env.QWEN_API_KEY = "mock";
  process.env.QWEN_BASE_URL = `http://127.0.0.1:${port}/v1`;
  process.env.PUBLIC_MODEL = "qwen-flash";
  process.env.AUDIT_MODEL = "qwen-plus";
  process.env.MODEL_LADDER = "qwen-flash,qwen-plus";
  process.env.MONTHLY_BUDGET_USD = "10";

  // Drop any client another test file already built. The clients cache
  // lazily, and vitest may share a module registry between files - so without
  // this, a client aimed at the real provider survives into this test.
  const { resetProviders } = await import("../06-ai/providers.js");
  resetProviders();

  const { auditRoute } = await import("../07-routes/audit.js");
  const { historyRoute, historyItemRoute } = await import("../07-routes/history.js");
  const { attachRequestId } = await import("../04-http/request.js");

  const server = express();
  server.use(express.json({ limit: "10mb" }));
  server.use(attachRequestId);
  // Operator, not public: the demo path pins the cheapest model and skips the
  // ladder, which is not what this is testing.
  server.use((req, _res, next) => {
    req.isPublic = false;
    next();
  });
  server.post("/api/audit", auditRoute);
  server.get("/api/history", historyRoute);
  server.get("/api/history/:ref", historyItemRoute);

  app = server.listen(0, "127.0.0.1");
  await new Promise((r) => app.once("listening", r));
  base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
});

afterAll(async () => {
  if (!live) return;
  await new Promise<void>((r) => app.close(() => r()));
  await new Promise<void>((r) => provider.close(() => r()));
  await closeDatabase();
});

beforeEach(async () => {
  if (!live) return;
  callCount = 0;
  await query("DELETE FROM spend_entry");
  await query("DELETE FROM weakness");
  await query("DELETE FROM inspection");
  await query("DELETE FROM spend_window");
});

function audit(inputCode: string, extra: Record<string, unknown> = {}) {
  return fetch(`${base}/api/audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ inputCode, ...extra }),
  });
}

describeDb("7.1 an audit is recorded, not just returned", () => {
  it("returns the report AND a reference to find it again", async () => {
    const res = await audit("const q = 'SELECT * FROM u WHERE e=' + email;");
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.findings).toHaveLength(2);
    // The MCP server's sentinel_audit_code depends on this field.
    expect(body.inspectionRef).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("writes the findings as rows, worst first", async () => {
    await audit("some vulnerable code");

    const rows = await query<{ gravity: string; gravity_order: number }>(
      "SELECT gravity, gravity_order FROM weakness ORDER BY gravity_order",
    );
    expect(rows.map((r) => r.gravity)).toEqual(["CRITICAL", "LOW"]);
  });

  it("records tokens and cost from the provider's own numbers", async () => {
    await audit("code");
    const rows = await query<{
      tokens_sent: number;
      tokens_returned: number;
      cost_usd: string;
      run_state: string;
    }>("SELECT tokens_sent, tokens_returned, cost_usd, run_state FROM inspection");

    expect(rows[0].tokens_sent).toBe(1200);
    expect(rows[0].tokens_returned).toBe(400);
    expect(Number(rows[0].cost_usd)).toBeGreaterThan(0);
    expect(rows[0].run_state).toBe("succeeded");
  });
});

describeDb("7.1 the cache", () => {
  it("serves an identical payload without calling the provider again", async () => {
    const code = "exactly the same bytes";

    const first = await audit(code);
    expect(callCount).toBe(1);
    const firstBody = await first.json();

    const second = await audit(code);
    const secondBody = await second.json();

    // THE POINT: cost stops scaling with audits and starts scaling with
    // DISTINCT payloads.
    expect(callCount).toBe(1);
    expect(second.headers.get("x-audit-cache")).toBe("hit");
    expect(secondBody.inspectionRef).toBe(firstBody.inspectionRef);
    expect(secondBody.findings).toHaveLength(2);
  });

  it("calls the provider again for different content", async () => {
    await audit("payload one");
    await audit("payload two");
    expect(callCount).toBe(2);
  });

  it("a cache hit spends nothing", async () => {
    const code = "cached payload";
    await audit(code);
    const afterFirst = await query<{ charged_usd: string }>(
      "SELECT charged_usd FROM spend_window WHERE scope = 'service_monthly'",
    );

    await audit(code);
    const afterSecond = await query<{ charged_usd: string; held_usd: string }>(
      "SELECT charged_usd, held_usd FROM spend_window WHERE scope = 'service_monthly'",
    );

    expect(afterSecond[0].charged_usd).toBe(afterFirst[0].charged_usd);
    // And the hold taken for the attempt was returned - a hold that is never
    // released is money the ceiling loses for ever.
    expect(Number(afterSecond[0].held_usd)).toBeCloseTo(0, 6);
  });
});

describeDb("7.1 the budget is held and settled, never left dangling", () => {
  it("leaves nothing held once the audit completes", async () => {
    await audit("code that costs money");

    const rows = await query<{ held_usd: string; charged_usd: string }>(
      "SELECT held_usd, charged_usd FROM spend_window WHERE scope = 'service_monthly'",
    );
    expect(Number(rows[0].held_usd)).toBeCloseTo(0, 6);
    expect(Number(rows[0].charged_usd)).toBeGreaterThan(0);
  });

  it("writes a hold and a charge to the ledger", async () => {
    await audit("code");
    const rows = await query<{ movement: string }>(
      "SELECT movement FROM spend_entry ORDER BY spend_entry_id",
    );
    expect(rows.map((r) => r.movement)).toEqual(["hold", "charge"]);
  });

  it("refuses when the ceiling is exhausted, and says why", async () => {
    await query(
      `INSERT INTO spend_window (scope, period_label, ceiling_usd, charged_usd)
       VALUES ('service_monthly', $1, 0.000001, 0.000001)`,
      [periodLabel("service_monthly")],
    );

    const res = await audit("code");
    expect(res.status).toBe(429);
    expect((await res.json()).error).toMatch(/budget/i);
    // Refused before the provider was called - a refusal must cost nothing.
    expect(callCount).toBe(0);
  });
});

describeDb("7.1 history is served from the server", () => {
  it("lists past inspections with their counts", async () => {
    await audit("file one");
    await audit("file two");

    const res = await fetch(`${base}/api/history`);
    const body = await res.json();

    expect(body.available).toBe(true);
    expect(body.total).toBe(2);
    expect(body.items[0].weaknessCount).toBe(2);
    expect(body.items[0].criticalCount).toBe(1);
  });

  it("returns one full report by reference", async () => {
    const { inspectionRef } = await (await audit("one file")).json();
    const res = await fetch(`${base}/api/history/${inspectionRef}`);
    const body = await res.json();

    expect(body.findings).toHaveLength(2);
    expect(body.findings[0].severity).toBe("CRITICAL");
  });

  it("does not leak submitted source through the history list", async () => {
    await audit("const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';");
    const body = await (await fetch(`${base}/api/history`)).json();
    expect(JSON.stringify(body)).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("404s an unknown reference rather than erroring", async () => {
    const res = await fetch(`${base}/api/history/not-a-real-ref`);
    expect(res.status).toBe(404);
  });
});

/**
 * Fixture credentials are joined at runtime, never written as literals.
 * GitHub push protection rejects a commit containing one - correctly - and
 * clicking its override link is the habit that eventually lets a real key
 * through. See the note at the top of secret.test.ts.
 */
const fake = (...parts: string[]) => parts.join("");

describeDb("3.9 the deterministic layer, end to end", () => {
  // The mock provider always returns the same two findings and never
  // mentions a credential. Anything about a secret in these results came
  // from the scanner, not the model, which is what makes this a real test
  // of the merge rather than of the fixture.

  it("finds a committed key the model was never going to mention", async () => {
    const res = await audit(`const k = "${fake("AKIA", "IOSFODNN7EXAMPLE")}";`);
    const body = await res.json();

    const secret = body.findings.find((f: any) => f.detector === "secret");
    expect(secret).toBeDefined();
    expect(secret.confidence).toBe("certain");
    expect(secret.severity).toBe("Critical");
    expect(secret.cwe).toBe("CWE-798");
  });

  it("never puts the credential itself in the response", async () => {
    // The report is rendered, pasted into tickets, and stored in a database
    // that gets backed up. Quoting a live key copies it into all of those.
    const res = await audit(`const k = "${fake("AKIA", "IOSFODNN7EXAMPLE")}";`);
    expect(await res.text()).not.toContain(fake("AKIA", "IOSFODNN7EXAMPLE"));
  });

  it("refuses to call a payload secure when it contains a live credential", async () => {
    const res = await audit(`const k = "${fake("ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")}";`);
    const body = await res.json();
    expect(body.isSecure).toBe(false);
  });

  it("puts the certain finding above the model's opinions", async () => {
    const res = await audit(`const k = "${fake("AKIA", "IOSFODNN7EXAMPLE")}";`);
    const body = await res.json();
    expect(body.findings[0].detector).toBe("secret");
  });

  it("stores the detector and confidence as rows", async () => {
    await audit(`const k = "${fake("AKIA", "IOSFODNN7EXAMPLE")}";`);

    const rows = await query<{ detector: string; confidence: string; cwe: string }>(
      `SELECT detector, confidence, cwe FROM weakness
        WHERE detector = 'secret'`,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].confidence).toBe("certain");
    expect(rows[0].cwe).toBe("CWE-798");
  });

  it("gives the secret finding a stable identity like any other", async () => {
    await audit(`const k = "${fake("AKIA", "IOSFODNN7EXAMPLE")}";`);
    const rows = await query<{ n: string }>(
      `SELECT count(*) AS n FROM weakness
        WHERE detector = 'secret' AND weakness_identity_id IS NOT NULL`,
    );
    expect(Number(rows[0].n)).toBe(1);
  });

  it("stays quiet on clean code", async () => {
    const res = await audit("const total = items.reduce((a, b) => a + b, 0);");
    const body = await res.json();
    expect(body.findings.filter((f: any) => f.detector === "secret")).toHaveLength(0);
  });
});
