/**
 * runAudit's tenantClient parameter (6.ai, multi-tenancy phase 4) - the
 * wiring that lets a bring-your-own-key tenant's own client be used
 * instead of the operator's shared, memoized one.
 *
 * WHY A REAL HTTP SERVER, NOT A STUBBED CLIENT
 *   Same reasoning as malformed-report.test.ts: the real question is
 *   which Authorization header actually reaches the provider for a given
 *   call, which a stubbed client cannot show. One mock server plays both
 *   "the operator's configured endpoint" and "the tenant's own" - in real
 *   use they are the SAME provider endpoint, only the key differs, so one
 *   server telling the two callers apart by their Authorization header is
 *   the realistic shape, not a simplification.
 *
 * WHY THIS IS ITS OWN FILE
 *   malformed-report.test.ts already owns a real mock-server harness, but
 *   it is purpose-built for one narrow regression (the tool-call-to-
 *   JSON-mode fallback) and says so in its own header. This is a
 *   different concern - which client gets used at all - and does not
 *   belong wedged into that file's fixture.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { qwenClientWith } from "../06-ai/providers.js";

const REPORT = { findings: [], seniorDeveloperTips: [] };

let server: Server;
let base: string;
let authHeadersSeen: string[];

beforeAll(async () => {
  const app = express();
  app.use(express.json());
  app.post("/v1/chat/completions", (req, res) => {
    authHeadersSeen.push(req.headers.authorization ?? "");
    res.json({
      choices: [
        {
          finish_reason: "tool_calls",
          message: {
            tool_calls: [
              {
                type: "function",
                function: { name: "audit_report", arguments: JSON.stringify(REPORT) },
              },
            ],
          },
        },
      ],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    });
  });
  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

beforeEach(() => {
  authHeadersSeen = [];
  process.env.QWEN_API_KEY = "operator-key";
  process.env.QWEN_BASE_URL = base;
});

afterEach(() => {
  delete process.env.QWEN_API_KEY;
  delete process.env.QWEN_BASE_URL;
});

describe("runAudit's tenantClient parameter", () => {
  it("uses the operator's shared client when no tenantClient is passed", async () => {
    const { runAudit } = await import("../06-ai/audit.js");
    await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts");

    expect(authHeadersSeen).toHaveLength(1);
    expect(authHeadersSeen[0]).toBe("Bearer operator-key");
  });

  it("uses the tenant's own client when one is passed, never the operator's key", async () => {
    const { runAudit } = await import("../06-ai/audit.js");
    const tenantClient = qwenClientWith("tenant-own-key");

    await runAudit("const a = 1;", "qwen-plus", 2000, "a.ts", tenantClient);

    expect(authHeadersSeen).toHaveLength(1);
    expect(authHeadersSeen[0]).toBe("Bearer tenant-own-key");
    expect(authHeadersSeen[0]).not.toContain("operator-key");
  });

  it("a fresh tenant client is independent of the operator's memoized one", async () => {
    // qwenClientWith must never populate or read the module-level cache
    // qwenClient() uses - two tenants' audits running at the same time
    // must not race over which key wins it.
    const { runAudit } = await import("../06-ai/audit.js");

    const alice = qwenClientWith("alice-key");
    const bob = qwenClientWith("bob-key");

    await Promise.all([
      runAudit("const a = 1;", "qwen-plus", 2000, "a.ts", alice),
      runAudit("const b = 2;", "qwen-plus", 2000, "b.ts", bob),
    ]);

    expect(authHeadersSeen.sort()).toEqual(["Bearer alice-key", "Bearer bob-key"].sort());
  });
});
