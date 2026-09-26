import { describe, expect, it } from "vitest";
import {
  assessReader,
  knownVulnerabilitiesFor,
  LockoutTracker,
} from "../protocol-surface.js";

describe("knownVulnerabilitiesFor", () => {
  it("returns the Mifare Classic crypto1 entry", () => {
    const vulns = knownVulnerabilitiesFor("Mifare Classic");
    expect(vulns.length).toBe(1);
    expect(vulns[0].id).toBe("MIFARE-CLASSIC-CRYPTO1");
    expect(vulns[0].references.length).toBeGreaterThan(0);
  });

  it("returns nothing for a protocol with no known entry", () => {
    expect(knownVulnerabilitiesFor("DESFire EV3")).toEqual([]);
  });
});

describe("LockoutTracker", () => {
  it("reports unlimited/none with no observations", () => {
    const tracker = new LockoutTracker();
    expect(tracker.assess()).toEqual({ maxAttempts: "unlimited", lockoutDurationS: "none" });
  });

  it("detects a real lockout window from a gap after consecutive failures", () => {
    const tracker = new LockoutTracker();
    const base = Date.now();
    // Five failures spaced 100ms apart, then a 30s gap (the lockout),
    // then the reader responds again.
    for (let i = 0; i < 5; i++) tracker.record(false, base + i * 100);
    tracker.record(false, base + 30_500);

    const result = tracker.assess();
    expect(result.maxAttempts).toBe(6);
    expect(result.lockoutDurationS).toBeGreaterThan(20);
  });

  it("reports unlimited for a long run of failures with no unusual gap", () => {
    const tracker = new LockoutTracker();
    const base = Date.now();
    for (let i = 0; i < 25; i++) tracker.record(false, base + i * 100);

    expect(tracker.assess()).toEqual({ maxAttempts: "unlimited", lockoutDurationS: "none" });
  });

  it("resets the failure streak on an accepted attempt", () => {
    const tracker = new LockoutTracker();
    const base = Date.now();
    tracker.record(false, base);
    tracker.record(false, base + 100);
    tracker.record(true, base + 200);
    tracker.record(false, base + 300);

    const result = tracker.assess();
    expect(result.maxAttempts).toBe(2);
  });
});

describe("assessReader", () => {
  it("scores a reader with a known vuln, a timing oracle, and no lockout as high risk", () => {
    const tracker = new LockoutTracker();
    for (let i = 0; i < 25; i++) tracker.record(false, Date.now() + i * 50);

    const assessment = assessReader("Mifare Classic", {
      validUidTimingsUs: [50, 52, 49, 51, 50],
      invalidUidTimingsUs: [200, 198, 205, 199, 201],
      lockout: tracker,
    });

    expect(assessment.knownVulnerabilities.length).toBe(1);
    expect(assessment.uidLeakage?.isOracle).toBe(true);
    expect(assessment.lockoutBehavior.maxAttempts).toBe("unlimited");
    expect(assessment.attackSurfaceScore).toBeGreaterThan(60);
  });

  it("scores an unknown, well-behaved reader lower", () => {
    const assessment = assessReader("Unknown proprietary");
    expect(assessment.knownVulnerabilities).toEqual([]);
    expect(assessment.uidLeakage).toBeNull();
    expect(assessment.attackSurfaceScore).toBeLessThan(assessReader("Mifare Classic", {
      validUidTimingsUs: [50, 50, 50],
      invalidUidTimingsUs: [200, 200, 200],
    }).attackSurfaceScore);
  });

  it("clamps the score to 100 even with every risk factor present", () => {
    const tracker = new LockoutTracker();
    for (let i = 0; i < 25; i++) tracker.record(false, Date.now() + i * 50);
    const assessment = assessReader("Mifare Classic", {
      validUidTimingsUs: [50, 50, 50],
      invalidUidTimingsUs: [500, 500, 500],
      lockout: tracker,
    });
    expect(assessment.attackSurfaceScore).toBeLessThanOrEqual(100);
  });
});
