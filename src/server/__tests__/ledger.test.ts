/**
 * The audit ledger (6.10).
 *
 * WHY THE INTERESTING TESTS ARE ABOUT WHAT DID NOT RUN
 *   The whole table exists to tell four zero-finding outcomes apart: the
 *   detector ran and found nothing, it was switched off, it did not apply,
 *   or it errored. Every one of those produces a report with no findings
 *   from that detector, and only one of them means the code is clean.
 *
 *   So a test that only checks the happy path would pass against an
 *   implementation that collapsed all four into silence, which is the exact
 *   bug this is here to prevent.
 */
import { describe, expect, it } from "vitest";
import {
  describeLedger,
  newLedger,
  stepNotRun,
  stepRan,
  timeStep,
  type Ledger,
} from "../06-ai/ledger.js";

describe("6.10 recording steps", () => {
  it("keeps the order steps were appended in", async () => {
    // step_no comes from this order, not from a timestamp: several detectors
    // finish inside the same millisecond, and ordering by time would put
    // them in an arbitrary sequence.
    const ledger = newLedger();
    stepRan(ledger, "rules", 6);
    stepRan(ledger, "model", 3);
    stepRan(ledger, "secret", 1);

    expect(ledger.map((s) => s.stage)).toEqual(["rules", "model", "secret"]);
  });

  it("carries the count from before the merge", async () => {
    // The number that cannot be recovered afterwards. Once the merge drops a
    // model finding for duplicating a scanner's, the report shows one
    // finding and nothing shows that two detectors saw it.
    const ledger = newLedger();
    stepRan(ledger, "model", 7);
    stepRan(ledger, "secret", 2);
    stepRan(ledger, "merge", 8, undefined, {
      modelFindings: 7,
      deterministicFindings: 2,
      supersededByDeterministic: 1,
    });

    const merge = ledger.find((s) => s.stage === "merge")!;
    expect(merge.detail?.supersededByDeterministic).toBe(1);
  });
});

describe("6.10 the four ways to produce nothing", () => {
  it("tells off, skipped, failed and ran-clean apart", async () => {
    const ledger: Ledger = newLedger();

    stepRan(ledger, "secret", 0);
    stepNotRun(ledger, "dependency", "off", "DEPENDENCY_SCAN is not true");
    stepNotRun(ledger, "scanner", "skipped", "no target supplied");
    ledger.push({
      stage: "host",
      outcome: "failed",
      found: 0,
      reason: "ss needs root",
    });

    // All four found nothing. None of them means the same thing.
    expect(ledger.every((s) => s.found === 0)).toBe(true);
    expect(ledger.map((s) => s.outcome)).toEqual([
      "ran",
      "off",
      "skipped",
      "failed",
    ]);
  });

  it("requires a reason for anything that did not run", () => {
    // Mirrors ck_step_reason_present in migration 200. An 'off' row with no
    // reason is only marginally better than no row at all.
    const ledger = newLedger();
    stepNotRun(ledger, "dependency", "off", "DEPENDENCY_SCAN is not true");

    expect(ledger[0].reason).toBeTruthy();
  });
});

describe("6.10 a failing detector costs only its own findings", () => {
  it("records the failure and returns the fallback", async () => {
    // A detector that throws must not fail the audit. The report is worth
    // less without it, and worth nothing if the whole call dies.
    const ledger = newLedger();

    const result = await timeStep(
      ledger,
      "dependency",
      (r: { findings: string[] }) => r.findings.length,
      async () => {
        throw new Error("OSV responded 503");
      },
      { findings: [] },
    );

    expect(result).toEqual({ findings: [] });
    expect(ledger[0].outcome).toBe("failed");
    expect(ledger[0].reason).toContain("503");
  });

  it("times a step that succeeds and counts what it returned", async () => {
    const ledger = newLedger();

    await timeStep(
      ledger,
      "secret",
      (found: string[]) => found.length,
      async () => ["key one", "key two"],
      [],
    );

    expect(ledger[0].outcome).toBe("ran");
    expect(ledger[0].found).toBe(2);
    expect(ledger[0].elapsedMs).toBeGreaterThanOrEqual(0);
  });

  it("never throws, whatever the work throws", async () => {
    // Bookkeeping must not be able to fail an audit that succeeded.
    const ledger = newLedger();

    await expect(
      timeStep(
        ledger,
        "secret",
        () => 0,
        async () => {
          // A non-Error throw, which is the case a naive err.message breaks on.
          throw "a string, not an Error";
        },
        [],
      ),
    ).resolves.toEqual([]);

    expect(ledger[0].reason).toContain("a string");
  });
});

describe("6.10 the human-readable summary", () => {
  it("counts rules as rules, not as findings", () => {
    // `found` is a count of a different thing per stage. Calling six
    // selected rules "six findings" would be a small lie in a product whose
    // argument is that it does not tell small lies.
    const ledger = newLedger();
    stepRan(ledger, "rules", 6);
    expect(describeLedger(ledger)[0]).toContain("6 rules");
  });

  it("says why, for anything that did not run", () => {
    const ledger = newLedger();
    stepRan(ledger, "model", 4, 1200);
    stepNotRun(ledger, "dependency", "off", "DEPENDENCY_SCAN is not true");

    const lines = describeLedger(ledger);
    expect(lines[0]).toContain("4 findings");
    expect(lines[1]).toContain("DEPENDENCY_SCAN");
  });
});
