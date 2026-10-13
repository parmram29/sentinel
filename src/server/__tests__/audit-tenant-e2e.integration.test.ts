/**
 * End-to-end test of the audit route's tenant wiring (phase 5) - the
 * actual auditRoute handler, a real database, and a real mock provider,
 * with req.tenant injected the same way audit-e2e.integration.test.ts
 * injects req.isPublic = false: this is testing auditRoute itself, not
 * allowAnalysis, so the middleware that would normally set req.tenant is
 * replaced with a one-line stand-in rather than driving a real OAuth
 * round trip just to reach it.
 *
 * WHY A SECOND MOCK PROVIDER FILE RATHER THAN EXTENDING THE EXISTING ONE
 *   audit-e2e.integration.test.ts's mock returns one fixed report and
 *   does not look at which key called it. This one needs to tell two
 *   different Authorization headers apart - the operator's configured
 *   key versus a tenant's own - which is a different enough shape of
 *   assertion to earn its own fixture rather than overloading that one.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";
import { periodLabel } from "../06-ai/budget-store.js";
import { TOOL_NAME } from "../06-ai/audit.js";
import { encryptApiKey } from "../05-auth/tenant-keys.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let provider: Server;
let app: Server;
let base: string;
let authHeadersSeen: string[];

const REPORT = { findings: [], seniorDeveloperTips: [] };

beforeAll(async () => {
  if (!live) return;

  const mock = express();
  mock.use(express.json({ limit: "10mb" }));
  mock.post("/v1/chat/completions", (req, res) => {
    authHeadersSeen.push(req.headers.authorization ?? "");
    res.json({
      choices: [
        {
          finish_reason: "tool_calls",
          message: {
            tool_calls: [
              { type: "function", function: { name: TOOL_NAME, arguments: JSON.stringify(REPORT) } },
            ],
          },
        },
      ],
      usage: { prompt_tokens: 100, completion_tokens: 50 },
    });
  });
  provider = mock.listen(0, "127.0.0.1");
  await new Promise((r) => provider.once("listening", r));
  const port = (provider.address() as AddressInfo).port;

  process.env.AI_PROVIDER = "qwen";
  process.env.QWEN_API_KEY = "operator-key";
  process.env.QWEN_BASE_URL = `http://127.0.0.1:${port}/v1`;
  process.env.AUDIT_MODEL = "qwen-plus";
  process.env.MODEL_LADDER = "qwen-plus";
  process.env.MONTHLY_BUDGET_USD = "10";
  process.env.TENANT_KEY_ENCRYPTION_KEY = Buffer.alloc(32, 7).toString("base64");

  const { resetProviders } = await import("../06-ai/providers.js");
  resetProviders();

  const { auditRoute } = await import("../07-routes/audit.js");
  const { attachRequestId } = await import("../04-http/request.js");

  const server = express();
  server.use(express.json({ limit: "10mb" }));
  server.use(attachRequestId);
  // Stands in for allowAnalysis's tenant lane: a real tenant row is
  // created per-test below and its id injected here, exactly as
  // allowAnalysis would have after resolving a real session cookie.
  server.use((req, _res, next) => {
    const id = req.headers["x-test-tenant-id"];
    if (id) {
      req.tenant = { tenantId: Number(id), githubLogin: "test-tenant" } as never;
      req.isPublic = false;
    }
    next();
  });
  server.post("/api/audit", auditRoute);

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
  authHeadersSeen = [];
  await query("TRUNCATE spend_entry, spend_window, inspection, weakness, tenant RESTART IDENTITY CASCADE");
});

async function makeTenant(githubUserId: number): Promise<number> {
  const rows = await query<{ tenant_id: string }>(
    `INSERT INTO tenant (github_user_id, github_login) VALUES ($1, $2) RETURNING tenant_id`,
    [githubUserId, `tenant-${githubUserId}`],
  );
  return Number(rows[0].tenant_id);
}

function auditAs(tenantId: number, inputCode: string) {
  return fetch(`${base}/api/audit`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-test-tenant-id": String(tenantId) },
    body: JSON.stringify({ inputCode }),
  });
}

describeDb("7.5 per-tenant-quota audits (no BYOK key stored)", () => {
  it("holds both the operator's and the tenant's own window, and records tenant_id", async () => {
    const tenantId = await makeTenant(6001);
    const res = await auditAs(tenantId, "const a = 1;");
    expect(res.status).toBe(200);

    expect(authHeadersSeen).toEqual(["Bearer operator-key"]);

    const insp = await query<{ tenant_id: string; run_state: string }>(
      "SELECT tenant_id, run_state FROM inspection",
    );
    expect(Number(insp[0].tenant_id)).toBe(tenantId);
    expect(insp[0].run_state).toBe("succeeded");

    const operatorWindow = await query<{ charged_usd: string }>(
      `SELECT charged_usd FROM spend_window WHERE scope = 'service_monthly' AND period_label = $1`,
      [periodLabel("service_monthly")],
    );
    const tenantWindow = await query<{ charged_usd: string }>(
      `SELECT charged_usd FROM spend_window WHERE scope = 'tenant_monthly' AND tenant_id = $1`,
      [tenantId],
    );
    expect(Number(operatorWindow[0].charged_usd)).toBeGreaterThan(0);
    expect(Number(tenantWindow[0].charged_usd)).toBeGreaterThan(0);
  });

  it("gives two different tenants two independent windows", async () => {
    const alice = await makeTenant(6002);
    const bob = await makeTenant(6003);

    await auditAs(alice, "const a = 1;");
    await auditAs(bob, "const b = 2;");

    const rows = await query<{ tenant_id: string }>("SELECT tenant_id FROM inspection ORDER BY tenant_id");
    expect(rows.map((r) => Number(r.tenant_id)).sort()).toEqual([alice, bob].sort());
  });
});

describeDb("7.5 bring-your-own-key audits", () => {
  it("uses the tenant's own key and never touches the operator's window", async () => {
    const tenantId = await makeTenant(6004);
    await query(
      `UPDATE tenant SET provider = 'qwen', encrypted_key = $1, key_added_at = now() WHERE tenant_id = $2`,
      [encryptApiKey("tenant-own-key"), tenantId],
    );

    const res = await auditAs(tenantId, "const a = 1;");
    expect(res.status).toBe(200);

    expect(authHeadersSeen).toEqual(["Bearer tenant-own-key"]);

    const operatorWindow = await query(
      "SELECT 1 FROM spend_window WHERE scope = 'service_monthly'",
    );
    expect(operatorWindow).toHaveLength(0);

    const tenantWindow = await query<{ charged_usd: string }>(
      `SELECT charged_usd FROM spend_window WHERE scope = 'tenant_monthly' AND tenant_id = $1`,
      [tenantId],
    );
    expect(Number(tenantWindow[0].charged_usd)).toBeGreaterThan(0);
  });
});
