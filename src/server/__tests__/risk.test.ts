/**
 * Risk scoring (section L.5).
 *
 * THE TEST THAT MATTERS MOST
 *   The one asserting a probable CRITICAL outranks a certain HIGH. It
 *   originally asserted the opposite, expecting the score to reproduce 6.7's
 *   rule that only a certain finding may fail a build, and it failed.
 *
 *   The arithmetic was right and the expectation was wrong: a one-in-five
 *   chance of something catastrophic does deserve a reviewer's eye before a
 *   two-in-three chance of something merely serious. What the failure
 *   exposed is that reading order and blocking are different decisions with
 *   different criteria, which is why blocksMerge exists separately.
 *
 *   Tuning a constant until the original assertion passed would have fitted
 *   the model to a guess and lost that distinction.
 */
import { describe, expect, it } from "vitest";
import {
  blocksMerge,
  byRisk,
  detectorReliability,
  exposureOf,
  impactOf,
  probabilityReal,
  scoreFinding,
  signalsFor,
} from "../../lib/risk.js";
import type { Finding } from "../../types.js";

const f = (over: Partial<Finding> = {}): Finding => ({
  finding: "something",
  domain: "SQL Injection",
  severity: "High",
  remediation: "fix it",
  detector: "model",
  confidence: "probable",
  ...over,
});

describe("L.5 impact is geometric, not linear", () => {
  it("quadruples per severity step", () => {
    expect(impactOf("INFO")).toBe(1);
    expect(impactOf("LOW")).toBe(4);
    expect(impactOf("MEDIUM")).toBe(16);
    expect(impactOf("HIGH")).toBe(64);
    expect(impactOf("CRITICAL")).toBe(256);
  });

  it("does not let a handful of MEDIUMs outweigh one CRITICAL", () => {
    // The failure a linear 1..5 scale has. Remote code execution is not five
    // verbose error messages.
    expect(impactOf("MEDIUM") * 5).toBeLessThan(impactOf("CRITICAL"));
    expect(impactOf("HIGH") * 3).toBeLessThan(impactOf("CRITICAL"));
  });

  it("treats an unrecognised severity as INFO, never as CRITICAL", () => {
    // A malformed response must not be able to push itself to the top.
    expect(impactOf("catastrophic")).toBe(1);
    expect(impactOf("")).toBe(1);
  });

  it("is case insensitive, because providers are not consistent", () => {
    expect(impactOf("critical")).toBe(impactOf("CRITICAL"));
    expect(impactOf("Informational")).toBe(impactOf("INFO"));
  });
});

describe("L.5 reliability is measured, not asserted", () => {
  it("does not give a perfect scorer a probability of 1", () => {
    // 7 of 7 has a Wilson lower bound of 0.646, not 1.0. No finite sample
    // supports certainty, and a 1 propagates through the product as such.
    const r = detectorReliability("secret");
    expect(r).toBeGreaterThan(0.6);
    expect(r).toBeLessThan(0.98);
  });

  it("puts an unmeasured detector below a coin flip", () => {
    // The way to raise this is to measure, not to raise the constant.
    expect(detectorReliability("model")).toBeLessThan(0.5);
  });

  it("ranks a measured detector above an unmeasured one", () => {
    expect(detectorReliability("secret")).toBeGreaterThan(
      detectorReliability("model"),
    );
  });

  it("discounts an opinion against a mechanical match", () => {
    const certain = probabilityReal("secret", "certain");
    const probable = probabilityReal("secret", "probable");
    expect(probable).toBeLessThan(certain);
  });
});

describe("L.5 ranking is expected loss, and it is not the blocking rule", () => {
  it("ranks a probable CRITICAL above a certain HIGH", () => {
    // THIS TEST ORIGINALLY ASSERTED THE OPPOSITE, AND IT FAILED.
    //
    //   The expectation was that the score would reproduce 6.7's rule that
    //   only a certain finding may fail a build. It does not:
    //
    //       certain HIGH       0.646 x  64 = 41.3
    //       probable CRITICAL  0.210 x 256 = 53.8
    //
    //   Impact quadruples per severity step, so certainty would need to be
    //   more than 4x stronger to overcome one step; it is about 3x.
    //
    //   And this ordering is right. A one-in-five chance of something
    //   catastrophic is worth a reviewer's eye before a two-in-three chance
    //   of something merely serious. Changing a constant to force the other
    //   answer would have been fitting the model to a guess.
    const verified = scoreFinding(
      f({ severity: "High", detector: "secret", confidence: "certain" }),
    );
    const guessed = scoreFinding(
      f({ severity: "Critical", detector: "model", confidence: "probable" }),
    );

    expect(guessed.score).toBeGreaterThan(verified.score);
  });

  it("still refuses to let that probable CRITICAL block a merge", () => {
    // What the failure above actually exposed: reading order and blocking
    // are different decisions. Expected loss is symmetric about who pays;
    // blocking is not, because the cost of being wrong lands on somebody who
    // did not choose to take the risk.
    expect(
      blocksMerge(f({ severity: "Critical", detector: "model", confidence: "probable" })),
    ).toBe(false);

    expect(
      blocksMerge(f({ severity: "High", detector: "secret", confidence: "certain" })),
    ).toBe(true);
  });

  it("blocks on evidence, not on severity", () => {
    // A MEDIUM it can prove blocks; a CRITICAL it is guessing at does not.
    expect(
      blocksMerge(f({ severity: "Medium", detector: "secret", confidence: "certain" })),
    ).toBe(true);
    expect(
      blocksMerge(f({ severity: "Critical", detector: "model", confidence: "certain" })),
    ).toBe(false); // model is unmeasured, so below the threshold
  });

  it("still ranks a certain CRITICAL above a certain HIGH", () => {
    // The discount must not swamp severity: within the same evidence class,
    // worse is still worse.
    const critical = scoreFinding(
      f({ severity: "Critical", detector: "secret", confidence: "certain" }),
    );
    const high = scoreFinding(
      f({ severity: "High", detector: "secret", confidence: "certain" }),
    );
    expect(critical.score).toBeGreaterThan(high.score);
  });

  it("orders a mixed list the way a reviewer should work it", () => {
    const ordered = byRisk([
      f({ severity: "Critical", detector: "model", confidence: "probable" }),
      f({ severity: "Critical", detector: "secret", confidence: "certain" }),
      f({ severity: "Low", detector: "secret", confidence: "certain" }),
    ]);

    expect(ordered[0].detector).toBe("secret");
    expect(ordered[0].severity).toBe("Critical");
    // The probable CRITICAL still beats the certain LOW: 256 x 0.39 against
    // 4 x 0.65. Confidence discounts, it does not invert severity.
    expect(ordered[1].severity).toBe("Critical");
    expect(ordered[2].severity).toBe("Low");
  });
});

describe("L.5 exposure nudges, it does not decide", () => {
  it("stays within a factor of two of neutral", () => {
    // Anything stronger would be a confident number with no reachability
    // analysis behind it, which is the failure this file exists to correct.
    const all = exposureOf({ inChangedCode: true, onRequestPath: true });
    expect(all).toBeLessThanOrEqual(2.5);
    expect(exposureOf({ isTestCode: true })).toBeGreaterThanOrEqual(0.4);
  });

  it("raises a finding on a request path", () => {
    expect(exposureOf({ onRequestPath: true })).toBeGreaterThan(exposureOf());
  });

  it("discounts test code without dismissing it", () => {
    // Test code is real code and can leak a real credential.
    const test = exposureOf({ isTestCode: true });
    expect(test).toBeLessThan(exposureOf());
    expect(test).toBeGreaterThan(0);
  });

  it("cannot flip severity on its own", () => {
    // A MEDIUM on a request path must not outrank a CRITICAL in a test file.
    const medium = scoreFinding(f({ severity: "Medium" }), {
      onRequestPath: true,
      inChangedCode: true,
    });
    const critical = scoreFinding(f({ severity: "Critical" }), {
      isTestCode: true,
    });
    expect(critical.score).toBeGreaterThan(medium.score);
  });
});

describe("L.5 reading the path for signals", () => {
  it("recognises a request-handling path", () => {
    expect(signalsFor("src/routes/login.ts").onRequestPath).toBe(true);
    expect(signalsFor("app/controllers/users.rb").onRequestPath).toBe(true);
    expect(signalsFor("src/lib/format.ts").onRequestPath).toBe(false);
  });

  it("recognises test code", () => {
    expect(signalsFor("src/__tests__/auth.test.ts").isTestCode).toBe(true);
    expect(signalsFor("spec/models/user_spec.rb").isTestCode).toBe(true);
    expect(signalsFor("src/auth/session.ts").isTestCode).toBe(false);
  });

  it("copes with no path at all", () => {
    expect(() => signalsFor(null)).not.toThrow();
    expect(signalsFor(null).onRequestPath).toBe(false);
  });
});

describe("L.5 the score can be interrogated", () => {
  it("explains itself in one checkable sentence", () => {
    // A ranking a reviewer cannot question is a ranking they will not trust.
    // Every number is reconstructible from this sentence, which is what
    // "cosine distance 0.71" cannot offer.
    const s = scoreFinding(
      f({ severity: "Critical", detector: "secret", confidence: "certain" }),
    );

    expect(s.explanation).toContain("Critical");
    expect(s.explanation).toContain("secret");
    expect(s.explanation).toContain("7/7 correct on the corpus");
    expect(s.explanation).toContain("P(real)");
  });

  it("says plainly when a detector has never been measured", () => {
    const s = scoreFinding(f({ detector: "model" }));
    expect(s.explanation).toContain("not yet measured");
  });

  it("returns the factors, not just the product", () => {
    const s = scoreFinding(f({ severity: "High" }), { onRequestPath: true });
    expect(s.score).toBeCloseTo(s.probability * s.impact * s.exposure, 10);
  });
});

describe("L.5 ordering is stable", () => {
  it("does not reorder equal findings between calls", () => {
    const items = [
      f({ severity: "High", domain: "A" }),
      f({ severity: "High", domain: "B" }),
      f({ severity: "High", domain: "C" }),
    ];
    expect(byRisk(items).map((x) => x.domain)).toEqual(
      byRisk(items).map((x) => x.domain),
    );
  });

  it("does not mutate the input", () => {
    const items = [f({ severity: "Low" }), f({ severity: "Critical" })];
    const before = items.map((x) => x.severity);
    byRisk(items);
    expect(items.map((x) => x.severity)).toEqual(before);
  });
});
