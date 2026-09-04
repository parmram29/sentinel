/**
 * Risk scoring (section L.5).
 *
 * THE TEST THAT MATTERS MOST
 *   The one comparing a certain HIGH against a probable CRITICAL. It has now
 *   been right in both directions, which is the interesting part.
 *
 *   It first asserted that the certain HIGH wins, expecting the score to
 *   reproduce 6.7's rule that only a certain finding may fail a build. That
 *   failed: at 7 observations the secret detector's lower bound was 0.646,
 *   and 0.646 x 64 = 41.3 against 0.210 x 256 = 53.8.
 *
 *   The arithmetic was right and the expectation was wrong. A one-in-five
 *   chance of something catastrophic does deserve a reviewer's eye before a
 *   two-in-three chance of something merely serious. What that exposed is
 *   that reading order and blocking are different decisions with different
 *   criteria, which is why blocksMerge exists separately - and that
 *   distinction survives everything below.
 *
 *   Then the corpus grew to 100 cases, the lower bound rose to 0.904, and
 *   the order crossed back over on its own: 57.9 against 53.8. No constant
 *   was touched. A detector is supposed to earn its ranking as evidence
 *   accumulates, and that is what earning it looks like.
 *
 *   Tuning a constant to force either answer would have fitted the model to
 *   a guess. Both orderings were correct for the evidence available at the
 *   time, which is the property that makes the score worth having.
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
    // 36 of 36 has a Wilson lower bound of 0.904, not 1.0. No finite sample
    // supports certainty, and a 1 propagates through the product as such.
    const r = detectorReliability("secret");
    expect(r).toBeGreaterThan(0.6);
    expect(r).toBeLessThan(0.98);
  });

  it("keeps the model below a coin flip, now on evidence rather than a guess", () => {
    // It was 0.35 as a deliberately pessimistic placeholder. qwen-plus
    // measured 0.353, which was luck to three decimals but did mean the
    // ranking never depended on a flattering number.
    //
    // deepseek-v4-pro measures 0.417 (50 of 97). Still under a coin flip,
    // which is the assertion that carries meaning here: the LOWER BOUND of
    // what the audit model gets right, whichever model it is, has never
    // reached 0.5. That is the fact blocksMerge() is built on.
    expect(detectorReliability("model")).toBeLessThan(0.5);
    expect(detectorReliability("model")).toBeCloseTo(0.417, 3);
  });

  it("ranks the stronger evidence above the weaker", () => {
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
  it("ranks a probable CRITICAL above a certain HIGH again, on the current model", () => {
    // THIS TEST ORIGINALLY ASSERTED THE OPPOSITE, AND IT FAILED.
    //
    //   The expectation was that the score would reproduce 6.7's rule that
    //   only a certain finding may fail a build. With 7 observations it did
    //   not:
    //
    //       certain HIGH       0.646 x  64 = 41.3
    //       probable CRITICAL  0.210 x 256 = 53.8
    //
    //   Impact quadruples per severity step, so certainty had to be more
    //   than 4x stronger to overcome one step; at 7/7 it was about 3x.
    //
    //   THEN THE CORPUS GREW TO 100 CASES AND THE ORDER CROSSED OVER:
    //
    //       certain HIGH       0.904 x  64 = 57.9
    //       probable CRITICAL  0.210 x 256 = 53.8
    //
    //   Nothing was tuned. The secret detector's lower bound rose from 0.646
    //   to 0.904 purely because it was measured 36 times instead of 7, and
    //   0.904 / 0.210 is 4.3x, which clears the 4x that one severity step
    //   costs.
    //
    //   THAT WAS THE CONSTRUCTION WORKING, NOT DRIFTING. A detector is
    //   supposed to earn its ranking as evidence accumulates.
    //
    //   THE VERSION ABOVE THEN FAILED TOO, WHEN THE AUDIT MODEL CHANGED:
    //
    //       probable CRITICAL  0.250 x 256 = 64.1
    //       certain HIGH       0.904 x  64 = 57.8
    //
    //   The comment two lines below this one used to say the ordering "would
    //   flip back if the model were ever measured above about 0.23".
    //   deepseek-v4-pro measured 0.417, and 0.417 x 0.6 is 0.250. The test
    //   predicted its own failure and then collected on it, which is the
    //   only reason this reversal got read instead of absorbed.
    //
    //   WHY THIS REVERSAL IS WEAKER EVIDENCE THAN THE LAST ONE. The 25-to-100
    //   crossover was more measurement of the same detector. This one is a
    //   different detector, and the two samples overlap:
    //
    //       qwen-plus        43.8%   95% CI [35.3, 52.7]   n=121
    //       deepseek-v4-pro  51.5%   95% CI [41.7, 61.2]   n=97
    //
    //   So the ordering moved on a difference nobody demonstrated. It is
    //   still the right constant - scoring with a reliability measured on a
    //   model that is no longer in the request path would be staler, not
    //   safer - but the ordering is provisional and this test exists to make
    //   the next flip visible too.
    const verified = scoreFinding(
      f({ severity: "High", detector: "secret", confidence: "certain" }),
    );
    const guessed = scoreFinding(
      f({ severity: "Critical", detector: "model", confidence: "probable" }),
    );

    expect(guessed.score).toBeGreaterThan(verified.score);

    // And the margin is narrow, which is the honest part: one severity step
    // is worth roughly four times an evidence step, so this ordering flips
    // back the moment the model is measured below about 0.23 again. Both
    // sides of that line are one re-measurement away.
    expect(guessed.score / verified.score).toBeLessThan(1.15);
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
    ).toBe(false); // measured at 0.353, below the 0.6 blocking threshold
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
    // The probable CRITICAL still beats the certain LOW: 256 x 0.21 against
    // 4 x 0.90. Confidence discounts, it does not invert severity.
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
    expect(s.explanation).toContain("36/36 correct on the corpus");
    expect(s.explanation).toContain("P(real)");
  });

  it("reports the model's measured counts, now that it has some", () => {
    // THIS TEST USED TO ASSERT THE OPPOSITE, and the change is the point.
    //
    //   It read: expect(s.explanation).toContain("not yet measured"). That
    //   was true for as long as the model had never been run against the
    //   corpus, and it stopped being true the moment somebody paid for a
    //   100-file evaluation. Updating it is the work landing, not a test
    //   being weakened.
    //
    //   50 of 97 with the rule pack on: deepseek-v4-pro finds nearly
    //   everything (recall 0.943) and is wrong about as often as it is right
    //   when it speaks (precision 0.515). The denominator is 97 rather than
    //   100 files' worth because JSON mode, which this model needs, lost 5
    //   files to unparseable output where the forced schema lost none.
    const s = scoreFinding(f({ detector: "model" }));
    expect(s.explanation).toContain("50/97 correct on the corpus");
    expect(s.explanation).not.toContain("not yet measured");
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
