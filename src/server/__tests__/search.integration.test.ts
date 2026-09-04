/**
 * Integration tests for full-text search over findings (2.5, 7.8.3).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  recordInspection,
  searchWeaknesses,
  weaknessCategories,
} from "../02-data/inspection.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";
import type { AuditResult } from "../../types.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

function report(findings: Array<[string, string, string, string]>): AuditResult {
  return {
    isSecure: false,
    Secure: false,
    findings: findings.map(([severity, domain, finding, remediation]) => ({
      severity, domain, finding, remediation,
      affectedCode: "const secret = 'AKIAIOSFODNN7EXAMPLE';",
    })),
    seniorDeveloperTips: [],
    managementSummary: {
      complianceStatus: "NON_COMPLIANT", legalJurisdiction: "",
      executiveActionRequired: "", auditTrailId: "t",
    },
  };
}

beforeAll(async () => {
  if (!live) return;
  await query("DELETE FROM spend_entry");
  await query("DELETE FROM weakness");
  await query("DELETE FROM inspection");

  await recordInspection({
    payload: "file one", provider: "qwen", model: "qwen-flash",
    replyRoute: "tool", tokensSent: 1, tokensReturned: 1, costUsd: 0.0001,
    sourceLabel: "src/auth/login.ts",
    report: report([
      ["CRITICAL", "injection", "String-concatenated SQL in the login path", "Use a parameterised query"],
      ["HIGH", "authentication", "Password compared with a plain equality check", "Use a constant-time comparison"],
    ]),
  });
  await recordInspection({
    payload: "file two", provider: "qwen", model: "qwen-flash",
    replyRoute: "tool", tokensSent: 1, tokensReturned: 1, costUsd: 0.0001,
    sourceLabel: "src/api/proxy.ts",
    report: report([
      ["CRITICAL", "ssrf", "Server-side request forgery reaches link-local addresses", "Refuse private ranges"],
      ["MEDIUM", "headers", "Content Security Policy permits inline scripts", "Remove unsafe-inline"],
      ["LOW", "injection", "Log line built by concatenation", "Do not concatenate untrusted values into logs"],
    ]),
  });
  // A purpose-built pair for the ranking test: "timing attack" appears in one
  // SUMMARY and, separately, only in another finding's REMEDY.
  await recordInspection({
    payload: "file three", provider: "qwen", model: "qwen-flash",
    replyRoute: "tool", tokensSent: 1, tokensReturned: 1, costUsd: 0.0001,
    sourceLabel: "src/auth/token.ts",
    report: report([
      ["HIGH", "crypto", "Timing attack in the token comparison", "Use timingSafeEqual"],
      ["LOW", "crypto", "Weak random number generator for a nonce", "Also avoid a timing attack here by comparing in constant time"],
    ]),
  });
});

afterAll(async () => {
  if (!live) return;
  await closeDatabase();
});

describeDb("2.5 searching findings", () => {
  it("finds a term in the summary", async () => {
    const r = await searchWeaknesses("injection");
    expect(r.total).toBeGreaterThanOrEqual(1);
    expect(r.items[0].summary).toMatch(/SQL/);
  });

  it("matches word STEMS, which LIKE cannot", async () => {
    // "concatenated" and "concatenation" share a stem. A LIKE '%...%' search
    // would find one and miss the other, and nobody would ever know.
    const a = await searchWeaknesses("concatenate");
    expect(a.total).toBeGreaterThanOrEqual(2);
  });

  it("ranks a summary hit above a remedy-only hit", async () => {
    // THE REASON THE WEIGHTS EXIST. "timing attack" is the SUBJECT of one
    // finding and only a passing mention in another's remedy. Unweighted they
    // would rank identically, and a finding that merely mentions a term would
    // sit level with one that is actually about it.
    const r = await searchWeaknesses("timing attack");
    expect(r.total).toBe(2);
    expect(r.items[0].summary).toMatch(/^Timing attack/);
    expect(r.items[0].rank).toBeGreaterThan(r.items[1].rank);
  });

  it("ranks equally when two rows match with equal weight", async () => {
    // The first draft of the test above asserted a strict ordering over two
    // findings that both matched only via CATEGORY - equal weight, so equal
    // rank. The ranking was right and the test was wrong. Pinning the real
    // behaviour so nobody 'fixes' it later.
    const r = await searchWeaknesses("injection");
    expect(r.items.every((i) => i.rank === r.items[0].rank)).toBe(true);
  });

  it("returns a highlight showing WHY the row matched", async () => {
    const r = await searchWeaknesses("forgery");
    expect(r.items[0].highlight).toContain("<mark>");
  });

  it("handles a two-word phrase without silently ANDing it into nothing", async () => {
    // plainto_tsquery ANDs every word, so this would return zero and the user
    // would have no idea why. websearch_to_tsquery behaves like a search box.
    const r = await searchWeaknesses("SQL injection");
    expect(r.total).toBeGreaterThanOrEqual(1);
  });

  it("supports a quoted phrase", async () => {
    const loose = await searchWeaknesses("request forgery");
    const exact = await searchWeaknesses('"request forgery"');
    expect(exact.total).toBeGreaterThanOrEqual(1);
    expect(exact.total).toBeLessThanOrEqual(loose.total);
  });

  it("supports exclusion with a leading minus", async () => {
    const all = await searchWeaknesses("injection");
    const without = await searchWeaknesses("injection -SQL");
    expect(without.total).toBeLessThan(all.total);
  });

  it("does NOT throw on malformed input", async () => {
    // to_tsquery would throw on these, turning a typo into a 500. This text
    // arrives from a query string, so it must be survivable.
    for (const bad of ["((((", "a & | b", "'; DROP TABLE weakness; --", "!!!"]) {
      await expect(searchWeaknesses(bad)).resolves.toBeDefined();
    }
    // And the injection attempt above did not drop anything.
    expect((await searchWeaknesses("injection")).total).toBeGreaterThan(0);
  });

  it("never searches or returns the submitted source code", async () => {
    // offending_code is the most sensitive column here. Indexing it would
    // turn this endpoint into a way to read private code back out one query
    // at a time.
    const r = await searchWeaknesses("AKIAIOSFODNN7EXAMPLE");
    expect(r.total).toBe(0);
    expect(JSON.stringify(r)).not.toContain("AKIAIOSFODNN7EXAMPLE");
  });

  it("returns nothing for an empty query rather than everything", async () => {
    expect((await searchWeaknesses("   ")).total).toBe(0);
  });

  it("paginates", async () => {
    const first = await searchWeaknesses("injection", 1, 0);
    const second = await searchWeaknesses("injection", 1, 1);
    expect(first.items).toHaveLength(1);
    expect(second.items[0]?.summary).not.toBe(first.items[0].summary);
  });
});

describeDb("2.5 the tsvector is maintained by the database", () => {
  it("populates search on insert with no trigger and no backfill", async () => {
    const rows = await query<{ n: string }>(
      "SELECT count(*)::text AS n FROM weakness WHERE search IS NULL",
    );
    expect(rows[0].n).toBe("0");
  });

  it("updates search when the row changes", async () => {
    // A GENERATED column cannot drift. With a trigger, a bulk update that
    // bypassed it would silently stop the row being findable.
    await query(
      "UPDATE weakness SET summary = 'Prototype pollution via merge' WHERE gravity = 'MEDIUM'",
    );
    const r = await searchWeaknesses("prototype pollution");
    expect(r.total).toBe(1);
  });
});

describeDb("2.5 categories", () => {
  it("lists what is in the corpus, most common first", async () => {
    const cats = await weaknessCategories();
    expect(cats.length).toBeGreaterThan(0);
    expect(cats[0].count).toBeGreaterThanOrEqual(cats[cats.length - 1].count);
    expect(cats.some((c) => c.category === "injection")).toBe(true);
  });
});
