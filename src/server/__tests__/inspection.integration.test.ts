/**
 * Integration tests for the inspection store (server section 2.5).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * These cover the change that turns a returned-and-forgotten JSON blob into
 * rows: durable history, the content-addressed cache, and severity ordering
 * that a security tool cannot afford to get wrong.
 */
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import {
  cachedInspection,
  contentDigest,
  inspectionByRef,
  inspectionHistory,
  recordInspection,
  weaknessesFor,
} from "../02-data/inspection.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";
import type { AuditResult } from "../../types.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

function report(findings: Array<[string, string, string]> = []): AuditResult {
  return {
    isSecure: findings.length === 0,
    Secure: findings.length === 0,
    findings: findings.map(([severity, domain, finding]) => ({
      severity,
      domain,
      finding,
      remediation: `fix ${finding}`,
      affectedCode: `const secret = "${finding}"`,
      detailedSteps: ["step one", "step two"],
    })),
    seniorDeveloperTips: [],
    managementSummary: {
      complianceStatus: findings.length === 0 ? "COMPLIANT" : "NON_COMPLIANT",
      legalJurisdiction: "",
      executiveActionRequired: "",
      auditTrailId: "trail",
    },
  };
}

function input(payload: string, model = "qwen-flash", findings = report()) {
  return {
    payload,
    provider: "qwen",
    model,
    replyRoute: "tool" as const,
    report: findings,
    tokensSent: 100,
    tokensReturned: 50,
    costUsd: 0.000123,
    sourceLabel: "src/auth/login.ts",
  };
}

beforeEach(async () => {
  if (!live) return;
  await query("DELETE FROM spend_entry");
  await query("DELETE FROM weakness");
  await query("DELETE FROM inspection");
  await query("DELETE FROM engagement");
});

afterAll(async () => {
  if (!live) return;
  await closeDatabase();
});

describeDb("2.5 findings become rows", () => {
  it("stores every finding, and returns them worst first", async () => {
    const stored = await recordInspection(
      input("code", "qwen-flash", report([
        ["LOW", "logging", "no failed-login log"],
        ["CRITICAL", "injection", "concatenated SQL"],
        ["MEDIUM", "headers", "missing CSP"],
        ["HIGH", "auth", "password compared with =="],
      ])),
    );

    const found = await weaknessesFor(stored!.inspectionId);
    // Sorting by the WORD gives CRITICAL, HIGH, INFO, LOW, MEDIUM - which
    // buries MEDIUM under LOW. gravity_order is what prevents that.
    expect(found.map((f) => f.severity)).toEqual([
      "CRITICAL",
      "HIGH",
      "MEDIUM",
      "LOW",
    ]);
  });

  it("keeps the model's own ordering within one severity", async () => {
    const stored = await recordInspection(
      input("code", "qwen-flash", report([
        ["HIGH", "a", "first"],
        ["HIGH", "b", "second"],
        ["HIGH", "c", "third"],
      ])),
    );
    const found = await weaknessesFor(stored!.inspectionId);
    expect(found.map((f) => f.finding)).toEqual(["first", "second", "third"]);
  });

  it("maps an unrecognised severity to INFO rather than guessing high", async () => {
    // Guessing high would let a malformed model response push itself to the
    // top of every report.
    const stored = await recordInspection(
      input("code", "qwen-flash", report([["SUPER_BAD", "x", "odd"]])),
    );
    expect((await weaknessesFor(stored!.inspectionId))[0].severity).toBe("INFO");
  });

  it("does NOT store the submitted source, only its digest", async () => {
    // People send private code to a security tool. Every byte kept can leak.
    const secret = "const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';";
    await recordInspection(input(secret));

    const rows = await query<{ hit: string }>(
      `SELECT count(*)::text AS hit FROM inspection
        WHERE content_digest = $1`,
      [contentDigest(secret)],
    );
    expect(rows[0].hit).toBe("1");

    const dump = JSON.stringify(
      await query("SELECT * FROM inspection"),
    );
    expect(dump).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("records the report and its findings atomically", async () => {
    // A half-written report would say "no problems found" for an audit that
    // found several - silent, reassuring, and the worst possible failure.
    const bad = input("code", "qwen-flash", report([["HIGH", "x", "y"]]));
    // A summary far longer than any column would accept, to force a failure
    // partway through.
    bad.report.findings.push({
      severity: "HIGH",
      domain: "x",
      finding: "z",
      remediation: "r",
      // @ts-expect-error deliberately wrong type, to make the insert throw
      detailedSteps: { not: "an array" },
    });

    await expect(recordInspection(bad)).rejects.toThrow();
    expect(await query("SELECT 1 FROM inspection")).toHaveLength(0);
    expect(await query("SELECT 1 FROM weakness")).toHaveLength(0);
  });
});

describeDb("2.5 the content-addressed cache", () => {
  it("reproduces the WHOLE report, not most of it", async () => {
    // Found by running the app and looking at it: a cached audit came back
    // missing its "Worth knowing" section, because those fields were never
    // stored and the reconstruction filled the gap with an empty array. A
    // cache that returns a different answer to the one it cached is not a
    // cache, it is a second source of truth that disagrees with the first.
    const full = report([["HIGH", "auth", "Weak comparison"]]);
    full.seniorDeveloperTips = ["Both flaws sit in one request path.", "Run this per commit."];
    full.managementSummary.legalJurisdiction = "n/a";
    full.managementSummary.executiveActionRequired = "Fix before the next deploy.";

    await recordInspection(input("whole report", "qwen-flash", full));
    const hit = await cachedInspection("whole report", "qwen-flash");

    expect(hit!.report.seniorDeveloperTips).toEqual(full.seniorDeveloperTips);
    expect(hit!.report.managementSummary.legalJurisdiction).toBe("n/a");
    expect(hit!.report.managementSummary.executiveActionRequired).toBe(
      "Fix before the next deploy.",
    );
    expect(hit!.report.findings).toHaveLength(1);
  });

  it("returns a stored report for identical content and model", async () => {
    await recordInspection(input("same code", "qwen-flash", report([["HIGH", "a", "b"]])));
    const hit = await cachedInspection("same code", "qwen-flash");

    expect(hit).not.toBeNull();
    expect(hit!.report.findings).toHaveLength(1);
    expect(hit!.report.findings[0].severity).toBe("HIGH");
  });

  it("misses when one character differs", async () => {
    await recordInspection(input("same code"));
    expect(await cachedInspection("same cod3", "qwen-flash")).toBeNull();
  });

  it("misses on a different model, even for identical content", async () => {
    // A small fast model and a large careful one give different answers.
    // Serving the cheap one to somebody who asked for the good one would be
    // quietly wrong.
    await recordInspection(input("same code", "qwen-flash"));
    expect(await cachedInspection("same code", "qwen-plus")).toBeNull();
  });

  it("refuses to store two successes for the same content and model", async () => {
    // The partial unique index makes the cache's correctness the DATABASE's
    // job rather than something the application must remember.
    await recordInspection(input("dup", "qwen-flash"));
    await expect(recordInspection(input("dup", "qwen-flash"))).rejects.toThrow(
      /ux_inspection_cache_tenant/,
    );
  });

  // 300 closed the same gap 260 closed for weakness_identity, one table
  // over: this index had no tenant_id at all until now, so two different
  // tenants auditing byte-identical content used to collide on it - the
  // second tenant's request failing outright with a 500 rather than
  // getting their own cache slot. Proven here the same way identity.
  // integration.test.ts proves the weakness_identity case: two tenants,
  // same content, both succeed.
  it("lets two different tenants each cache a success for the same content and model (migration 300)", async () => {
    const tenantRows = await query<{ tenant_id: string }>(
      `INSERT INTO tenant (github_user_id, github_login)
       VALUES (9101, 'alice-cache'), (9102, 'bob-cache')
       RETURNING tenant_id`,
    );
    const [aliceId, bobId] = tenantRows.map((r) => Number(r.tenant_id));

    await expect(
      recordInspection({ ...input("shared payload", "qwen-flash"), tenantId: aliceId }),
    ).resolves.not.toBeNull();
    await expect(
      recordInspection({ ...input("shared payload", "qwen-flash"), tenantId: bobId }),
    ).resolves.not.toBeNull();
  });
});

describeDb("2.5 history", () => {
  it("returns newest first with counts, and paginates", async () => {
    for (let i = 0; i < 5; i++) {
      await recordInspection(
        input(`file ${i}`, "qwen-flash", report([
          ["CRITICAL", "injection", `crit ${i}`],
          ["LOW", "logging", `low ${i}`],
        ])),
      );
    }

    const page = await inspectionHistory(null, 2, 0);
    expect(page.total).toBe(5);
    expect(page.items).toHaveLength(2);
    expect(page.items[0].weaknessCount).toBe(2);
    expect(page.items[0].criticalCount).toBe(1);

    const next = await inspectionHistory(null, 2, 2);
    expect(next.items[0].ref).not.toBe(page.items[0].ref);
  });

  it("counts an inspection with no findings as zero, not as missing", async () => {
    // An inner join would drop clean results entirely, so a codebase with no
    // problems would appear to have never been audited.
    await recordInspection(input("clean code"));
    const page = await inspectionHistory(null, 10, 0);
    expect(page.total).toBe(1);
    expect(page.items[0].weaknessCount).toBe(0);
    expect(page.items[0].clean).toBe(true);
  });

  it("fetches one full report by reference", async () => {
    const stored = await recordInspection(
      input("code", "qwen-flash", report([["HIGH", "auth", "weak hash"]])),
    );
    const found = await inspectionByRef(stored!.publicRef);
    expect(found?.report.findings[0].finding).toBe("weak hash");
  });

  it("returns null for a malformed reference instead of throwing", async () => {
    // A uuid column rejects a non-uuid, so this would be a 500 rather than a
    // 404 without the guard.
    expect(await inspectionByRef("not-a-uuid")).toBeNull();
    expect(await inspectionByRef("../../etc/passwd")).toBeNull();
  });
});
