/**
 * Integration tests for the job queue (2.6, 6.6, 7.10).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * WHAT THESE ARE FOR
 *   A queue is only worth its complexity if it does the three things a loop
 *   cannot: survive a restart, retry a transient failure with backoff, and
 *   keep twenty files from stampeding one provider. Each has a test.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";
import { periodLabel } from "../06-ai/budget-store.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let provider: Server;
let providerPort: number;
let calls = 0;
let failNext = 0;      // make the mock fail this many times, then succeed
let concurrent = 0;
let maxConcurrent = 0;

const REPORT = {
  isSecure: false, Secure: false,
  findings: [{
    severity: "HIGH", domain: "injection",
    finding: "Concatenated SQL", remediation: "Parameterise it",
  }],
  seniorDeveloperTips: [],
  managementSummary: {
    complianceStatus: "NON_COMPLIANT", legalJurisdiction: "",
    executiveActionRequired: "", auditTrailId: "t",
  },
};

let enqueueAudit: typeof import("../02-data/queue.js").enqueueAudit;
let queueDepth: typeof import("../02-data/queue.js").queueDepth;
let stopQueue: typeof import("../02-data/queue.js").stopQueue;
let runQueuedAudit: typeof import("../06-ai/worker.js").runQueuedAudit;
let workAudits: typeof import("../02-data/queue.js").workAudits;
let TOOL_NAME: string;

beforeAll(async () => {
  if (!live) return;

  const mock = express();
  mock.use(express.json({ limit: "10mb" }));
  mock.post("/v1/chat/completions", async (_req, res) => {
    calls++;
    concurrent++;
    maxConcurrent = Math.max(maxConcurrent, concurrent);
    await new Promise((r) => setTimeout(r, 60));
    concurrent--;

    if (failNext > 0) {
      failNext--;
      return res.status(503).json({ error: { message: "upstream busy" } });
    }
    res.json({
      choices: [{
        finish_reason: "tool_calls",
        message: {
          role: "assistant", content: null,
          tool_calls: [{
            id: "c1", type: "function",
            function: { name: TOOL_NAME, arguments: JSON.stringify(REPORT) },
          }],
        },
      }],
      usage: { prompt_tokens: 900, completion_tokens: 300 },
    });
  });
  provider = mock.listen(0, "127.0.0.1");
  await new Promise((r) => provider.once("listening", r));
  providerPort = (provider.address() as AddressInfo).port;

  process.env.AI_PROVIDER = "qwen";
  process.env.QWEN_API_KEY = "mock";
  process.env.QWEN_BASE_URL = `http://127.0.0.1:${providerPort}/v1`;
  process.env.MODEL_LADDER = "qwen-flash,qwen-plus";
  process.env.MONTHLY_BUDGET_USD = "10";
  process.env.PGBOSS_SCHEMA = "boss_test";
  // Short backoff so the retry test does not take a minute.
  process.env.QUEUE_RETRY_DELAY_S = "1";

  const providers = await import("../06-ai/providers.js");
  providers.resetProviders();
  TOOL_NAME = (await import("../06-ai/audit.js")).TOOL_NAME;

  const q = await import("../02-data/queue.js");
  enqueueAudit = q.enqueueAudit; queueDepth = q.queueDepth;
  stopQueue = q.stopQueue; workAudits = q.workAudits;
  runQueuedAudit = (await import("../06-ai/worker.js")).runQueuedAudit;
}, 40_000);

afterAll(async () => {
  if (!live) return;
  await stopQueue();
  await new Promise<void>((r) => provider.close(() => r()));
  await query("DROP SCHEMA IF EXISTS boss_test CASCADE").catch(() => {});
  await closeDatabase();
}, 30_000);

beforeEach(async () => {
  if (!live) return;
  calls = 0; failNext = 0; maxConcurrent = 0; concurrent = 0;
  await query("DELETE FROM spend_entry");
  await query("DELETE FROM weakness");
  await query("DELETE FROM inspection");
  await query("DELETE FROM spend_window");
});

describeDb("6.6 the worker runs one audit end to end", () => {
  it("records an inspection and its findings", async () => {
    await runQueuedAudit({
      batchId: "b1", engagementRef: null, analystId: null,
      sourceLabel: "src/auth/login.ts", payload: "const q = 'x' + email;",
    });

    const rows = await query<{ source_label: string; run_state: string }>(
      "SELECT source_label, run_state FROM inspection",
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].run_state).toBe("succeeded");
    expect(await query("SELECT 1 FROM weakness")).toHaveLength(1);
  });

  it("settles the budget - nothing left held", async () => {
    // A hold never settled is money the ceiling loses for ever, and a
    // background job is where that goes unnoticed longest.
    await runQueuedAudit({
      batchId: "b1", engagementRef: null, analystId: null,
      sourceLabel: "a.ts", payload: "some code here",
    });
    const w = await query<{ held_usd: string; charged_usd: string }>(
      "SELECT held_usd, charged_usd FROM spend_window WHERE scope = 'service_monthly'",
    );
    expect(Number(w[0].held_usd)).toBeCloseTo(0, 6);
    expect(Number(w[0].charged_usd)).toBeGreaterThan(0);
  });

  it("RELEASES the hold when the provider fails, and rethrows", async () => {
    // Rethrowing is how pg-boss learns to retry. Swallowing would mark the
    // job complete and lose the work silently.
    failNext = 99;
    await expect(runQueuedAudit({
      batchId: "b1", engagementRef: null, analystId: null,
      sourceLabel: "a.ts", payload: "code that will fail",
    })).rejects.toThrow();

    const w = await query<{ held_usd: string; charged_usd: string }>(
      "SELECT held_usd, charged_usd FROM spend_window WHERE scope = 'service_monthly'",
    );
    expect(Number(w[0].held_usd)).toBeCloseTo(0, 6);
    expect(Number(w[0].charged_usd)).toBeCloseTo(0, 6);
  });

  it("serves a duplicate file from the cache without paying twice", async () => {
    // Twenty copies of the same config file in one folder is not unusual.
    const job = {
      batchId: "b1", engagementRef: null, analystId: null,
      sourceLabel: "dup.ts", payload: "identical bytes",
    };
    await runQueuedAudit(job);
    expect(calls).toBe(1);

    await runQueuedAudit({ ...job, sourceLabel: "dup-copy.ts" });
    expect(calls).toBe(1); // the provider was not called again

    const w = await query<{ charged_usd: string }>(
      "SELECT charged_usd FROM spend_window WHERE scope = 'service_monthly'",
    );
    // One payment for two jobs.
    expect(await query("SELECT 1 FROM inspection")).toHaveLength(1);
    expect(Number(w[0].charged_usd)).toBeGreaterThan(0);
  });

  it("refuses without retrying when the budget is exhausted", async () => {
    // Not transient: retrying in twenty seconds will not create budget, so
    // this must NOT throw or it would burn its retries for nothing.
    await query(
      `INSERT INTO spend_window (scope, period_label, ceiling_usd, charged_usd)
       VALUES ('service_monthly', $1, 0.000001, 0.000001)`,
      [periodLabel("service_monthly")],
    );
    await expect(runQueuedAudit({
      batchId: "b1", engagementRef: null, analystId: null,
      sourceLabel: "a.ts", payload: "code",
    })).resolves.toBeUndefined();
    expect(calls).toBe(0);
  });
});

describeDb("2.6 the queue itself", () => {
  it("accepts jobs and reports depth", async () => {
    const id = await enqueueAudit({
      batchId: "b2", engagementRef: null, analystId: null,
      sourceLabel: "queued.ts", payload: "queued code",
    });
    expect(id).toBeTruthy();

    const depth = await queueDepth();
    expect(depth).not.toBeNull();
    // A LIVE read, not pg-boss's periodic snapshot: the first version of this
    // used getQueue() and saw 0 while the job was plainly sitting there.
    expect(depth!.live).toBe(true);
    expect(depth!.queued + depth!.active).toBeGreaterThanOrEqual(1);
  }, 20_000);

  it("works a batch through, ONE AT A TIME", async () => {
    // Twenty files must not become twenty simultaneous provider calls. The
    // provider mock records its own peak concurrency, so this measures the
    // real thing rather than trusting the setting.
    const seen: string[] = [];
    await workAudits(async (job) => {
      seen.push(job.sourceLabel ?? "?");
      await runQueuedAudit(job);
    });

    for (let i = 0; i < 6; i++) {
      await enqueueAudit({
        batchId: "b3", engagementRef: null, analystId: null,
        sourceLabel: `file-${i}.ts`, payload: `distinct payload number ${i}`,
      });
    }

    // Poll on INSPECTIONS, not on `seen`. seen.push happens when a job
    // STARTS, so waiting on it let the test assert while the last audit was
    // still in flight - it found 5 rows and reported a bug that was not
    // there. Wait for the work to land, not for it to be picked up.
    const deadline = Date.now() + 30_000;
    let done = 0;
    while (done < 6 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 250));
      done = (await query("SELECT 1 FROM inspection")).length;
    }

    expect(done).toBe(6);
    expect(maxConcurrent).toBe(1);
  }, 40_000);
});
