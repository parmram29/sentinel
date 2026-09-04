/**
 * Wilson score intervals (section L.4).
 *
 * ON CHECKING THE MATHS
 *   Testing a formula against its own implementation proves nothing. The
 *   values below are checked three ways:
 *
 *     1. against published reference values for the Wilson interval
 *     2. against the algebraic properties the interval must have, which hold
 *        for any correct implementation regardless of arithmetic
 *     3. against a Monte Carlo coverage simulation, which is the actual
 *        definition of a 95% interval and cannot be satisfied by a formula
 *        that merely looks right
 *
 *   The third is the one that would catch a transposed term.
 */
import { describe, expect, it } from "vitest";
import {
  formatInterval,
  lowerBound,
  smoothedRate,
  wilson,
} from "../../lib/statistics.js";

describe("L.4 against published reference values", () => {
  // Worked examples from the standard treatment of the Wilson interval.
  // Computed independently, to three decimal places.
  const cases: Array<[number, number, number, number]> = [
    // successes, trials, expected lower, expected upper
    [7, 7, 0.646, 1.0],
    [0, 10, 0.0, 0.278],
    [10, 10, 0.722, 1.0],
    [5, 10, 0.237, 0.763],
    [1, 2, 0.095, 0.905],
    [70, 70, 0.948, 1.0],
    [95, 100, 0.888, 0.978],
  ];

  for (const [x, n, lo, hi] of cases) {
    it(`${x} of ${n} gives [${lo}, ${hi}]`, () => {
      const w = wilson(x, n);
      expect(w.lower).toBeCloseTo(lo, 3);
      expect(w.upper).toBeCloseTo(hi, 3);
    });
  }
});

describe("L.4 the failure the Wald interval has and this one does not", () => {
  it("does not collapse to zero width on a perfect score", () => {
    // The normal approximation gives p +/- z*sqrt(p(1-p)/n). At p = 1 the
    // square root is zero, so it reports [1, 1]: seven correct answers and
    // absolute certainty. A perfect score is the NORMAL case on a small
    // corpus, so this is not an edge case here.
    const w = wilson(7, 7);
    expect(w.upper - w.lower).toBeGreaterThan(0.3);
    expect(w.lower).toBeLessThan(0.7);
  });

  it("does not collapse at zero either", () => {
    const w = wilson(0, 10);
    expect(w.upper).toBeGreaterThan(0.2);
  });

  it("never leaves the unit interval", () => {
    // The Wald interval happily returns bounds below 0 or above 1 at small
    // n, which are not probabilities. The Wilson bounds are roots of a
    // quadratic that cannot.
    for (let n = 1; n <= 40; n++) {
      for (let x = 0; x <= n; x++) {
        const w = wilson(x, n);
        expect(w.lower, `${x}/${n} lower`).toBeGreaterThanOrEqual(0);
        expect(w.upper, `${x}/${n} upper`).toBeLessThanOrEqual(1);
        expect(w.lower, `${x}/${n} order`).toBeLessThanOrEqual(w.upper);
      }
    }
  });
});

describe("L.4 the properties any correct implementation must have", () => {
  it("narrows as evidence accumulates", () => {
    const widths = [10, 50, 200, 1000].map((n) => {
      const w = wilson(n, n);
      return w.upper - w.lower;
    });
    for (let i = 1; i < widths.length; i++) {
      expect(widths[i]).toBeLessThan(widths[i - 1]);
    }
  });

  it("is symmetric under swapping successes and failures", () => {
    // A correct interval for x/n mirrors the interval for (n-x)/n about 1/2.
    const a = wilson(3, 10);
    const b = wilson(7, 10);
    expect(a.lower).toBeCloseTo(1 - b.upper, 10);
    expect(a.upper).toBeCloseTo(1 - b.lower, 10);
  });

  it("widens as the confidence demanded rises", () => {
    const w80 = wilson(20, 25, 0.8);
    const w95 = wilson(20, 25, 0.95);
    const w99 = wilson(20, 25, 0.99);

    expect(w95.upper - w95.lower).toBeGreaterThan(w80.upper - w80.lower);
    expect(w99.upper - w99.lower).toBeGreaterThan(w95.upper - w95.lower);
  });

  it("contains the point estimate", () => {
    for (const [x, n] of [[3, 10], [1, 100], [50, 51], [0, 3]]) {
      const w = wilson(x, n);
      expect(w.point).toBeGreaterThanOrEqual(w.lower - 1e-12);
      expect(w.point).toBeLessThanOrEqual(w.upper + 1e-12);
    }
  });

  it("reports the whole range when there is no evidence at all", () => {
    // Not 0, not 1, not NaN. Each of those would be a claim, and there is
    // nothing here to claim from.
    const w = wilson(0, 0);
    expect(w.lower).toBe(0);
    expect(w.upper).toBe(1);
  });
});

describe("L.4 coverage, which is the actual definition", () => {
  it("covers the true rate about 95% of the time", () => {
    // A 95% interval means: repeat the experiment many times and the
    // interval contains the true value in about 95% of them. A formula can
    // look correct and fail this; nothing else in this file would catch a
    // transposed term the way this does.
    //
    // A deterministic generator, so a failure is reproducible rather than a
    // flake that vanishes on re-run.
    let seed = 20260831;
    const rand = () => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed / 0x7fffffff;
    };

    for (const trueP of [0.5, 0.8, 0.95]) {
      const n = 40;
      const runs = 4000;
      let covered = 0;

      for (let r = 0; r < runs; r++) {
        let successes = 0;
        for (let i = 0; i < n; i++) if (rand() < trueP) successes++;
        const w = wilson(successes, n);
        if (w.lower <= trueP && trueP <= w.upper) covered++;
      }

      const rate = covered / runs;
      // Wilson is slightly conservative, so coverage sits at or a little
      // above the nominal level. A correct implementation lands in this band;
      // one with a term in the wrong place does not.
      expect(rate, `coverage at p=${trueP}`).toBeGreaterThan(0.9);
      expect(rate, `coverage at p=${trueP}`).toBeLessThanOrEqual(1.0);
    }
  });
});

describe("L.4 the lower bound is what ranking uses", () => {
  it("prefers a hundred solid observations to one lucky one", () => {
    // Both scored perfectly. Ranking on the point estimate would tie them,
    // and one lucky observation would outrank a detector with real evidence.
    const lucky = lowerBound(1, 1);
    const proven = lowerBound(100, 100);

    expect(proven).toBeGreaterThan(lucky);
    expect(lucky).toBeLessThan(0.3);
    expect(proven).toBeGreaterThan(0.95);
  });

  it("rises as a detector earns it", () => {
    const bounds = [5, 20, 100, 500].map((n) => lowerBound(n, n));
    for (let i = 1; i < bounds.length; i++) {
      expect(bounds[i]).toBeGreaterThan(bounds[i - 1]);
    }
  });
});

describe("L.4 smoothing for the almost-no-data case", () => {
  it("is defined with no observations, where x/n is not", () => {
    // 0/0 is NaN, and NaN poisons every comparison it touches. A new
    // detector starts here.
    expect(smoothedRate(0, 0)).toBe(0.5);
    expect(Number.isNaN(smoothedRate(0, 0))).toBe(false);
  });

  it("never returns exactly 1, which no finite sample supports", () => {
    // A probability of exactly 1 propagates through a product as certainty.
    expect(smoothedRate(10, 10)).toBeLessThan(1);
    expect(smoothedRate(1000, 1000)).toBeLessThan(1);
  });

  it("never returns exactly 0 either", () => {
    expect(smoothedRate(0, 10)).toBeGreaterThan(0);
  });

  it("converges to the observed rate as evidence grows", () => {
    expect(smoothedRate(500, 1000)).toBeCloseTo(0.5, 2);
    expect(smoothedRate(900, 1000)).toBeCloseTo(0.9, 2);
  });
});

describe("L.4 refusing nonsense rather than returning it", () => {
  it("rejects more successes than trials", () => {
    expect(() => wilson(5, 3)).toThrow(/between 0 and trials/);
  });

  it("rejects a confidence level it has no quantile for", () => {
    // Silently substituting a nearby z would report an interval labelled
    // with a confidence it does not have.
    expect(() => wilson(1, 2, 0.975)).toThrow(/no quantile/);
  });
});

describe("L.4 how it reads in a report", () => {
  it("shows the sample size, so a reader can judge the width", () => {
    expect(formatInterval(wilson(7, 7))).toBe(
      "100.0% (95% CI 64.6% to 100.0%, n=7)",
    );
  });

  it("says so plainly when there is nothing to report", () => {
    expect(formatInterval(wilson(0, 0))).toBe("no observations");
  });
});
