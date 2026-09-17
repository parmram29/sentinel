/**
 * Corroboration lift measurement (EVAL 5).
 *
 * WHY SYNTHETIC FINDINGS
 *   The instrument's own logic - bucket by tier, compare real-rates, apply the
 *   ship rule - must be correct before it is pointed at a real corpus, or a
 *   wrong number would look like a measured one. So these cases build findings
 *   with known detectors, known overlapping lines (so corroborate() fires), and
 *   a known realness per finding, then assert the verdict the ship rule must
 *   reach. The real corpus number comes from `npm run evaluate`; this proves the
 *   ruler is straight.
 */
import { describe, expect, it } from "vitest";
import {
  measureCorroborationLift,
  MIN_TIER_SAMPLES,
  type JudgedCase,
} from "../../eval/corroboration-lift.js";
import type { Detector, Finding } from "../../types.js";

let seq = 0;
/** A finding at a line, from a detector. Only the fields corroborate() reads. */
function mk(detector: Detector, line: number, affectedCode = ""): Finding {
  return {
    id: `f${seq++}`,
    detector,
    cwe: "CWE-000",
    lineStart: line,
    lineEnd: line,
    affectedCode,
  } as unknown as Finding;
}

/** A case with a same-input corroborated pair (model + secret on one line). */
function corroboratedPairCase(line: number, bothReal: boolean): { c: JudgedCase; findings: Finding[] } {
  const a = mk("model", line);
  const b = mk("secret", line);
  const real = new Set<Finding>(bothReal ? [a, b] : []);
  return { c: { findings: [a, b], isReal: (f) => real.has(f) }, findings: [a, b] };
}

/** N uncorroborated findings (one per case so nothing pairs), `realCount` real. */
function uncorroboratedCases(n: number, realCount: number): JudgedCase[] {
  const cases: JudgedCase[] = [];
  for (let i = 0; i < n; i++) {
    const f = mk("model", 100 + i);
    const isReal = i < realCount;
    cases.push({ findings: [f], isReal: (x) => isReal && x === f });
  }
  return cases;
}

describe("EVAL 5 corroboration lift", () => {
  it("counts a cross-detector line overlap as one corroborated pair, both marked", () => {
    const { c } = corroboratedPairCase(5, true);
    const lift = measureCorroborationLift([c]);
    const same = lift.tiers.find((t) => t.bucket === "same-input")!;
    expect(same.total).toBe(2); // both findings in the pair are corroborated
    expect(same.real).toBe(2);
    expect(lift.baseline.total).toBe(0);
  });

  it("declines to judge a tier with too few corroborated findings", () => {
    // One pair = 2 findings, below MIN_TIER_SAMPLES: the answer is "not yet".
    const { c } = corroboratedPairCase(5, true);
    const lift = measureCorroborationLift([c, ...uncorroboratedCases(10, 5)]);
    const v = lift.verdicts.find((v) => v.tier === "same-input")!;
    expect(v.justified).toBe(false);
    expect(v.reason).toMatch(/not measured yet/);
    expect(lift.anyJustified).toBe(false);
  });

  it("confirms a lift when corroborated findings are reliably more real", () => {
    // Enough corroborated same-input findings, all real, against a 50% baseline.
    const pairs: JudgedCase[] = [];
    for (let i = 0; i < MIN_TIER_SAMPLES; i++) pairs.push(corroboratedPairCase(i + 1, true).c);
    const lift = measureCorroborationLift([...pairs, ...uncorroboratedCases(20, 10)]);

    const same = lift.tiers.find((t) => t.bucket === "same-input")!;
    expect(same.total).toBeGreaterThanOrEqual(MIN_TIER_SAMPLES);
    expect(same.rate).toBe(1);
    expect(lift.baseline.rate).toBeCloseTo(0.5, 6);

    const v = lift.verdicts.find((v) => v.tier === "same-input")!;
    expect(v.justified).toBe(true);
    expect(v.margin).toBeGreaterThan(0);
    expect(lift.anyJustified).toBe(true);
  });

  it("refuses the multiplier when corroboration does not beat the baseline", () => {
    // Corroborated findings are only as real as the baseline (both ~50%), so the
    // lower bound cannot clear the baseline point rate - no measurable lift.
    const pairs: JudgedCase[] = [];
    for (let i = 0; i < MIN_TIER_SAMPLES; i++) pairs.push(corroboratedPairCase(i + 1, i % 2 === 0).c);
    const lift = measureCorroborationLift([...pairs, ...uncorroboratedCases(20, 18)]);

    const v = lift.verdicts.find((v) => v.tier === "same-input")!;
    expect(v.justified).toBe(false);
    expect(v.reason).toMatch(/no measurable lift/);
  });
});
