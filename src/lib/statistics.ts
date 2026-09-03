/**
 * ===========================================================================
 *  L.4  STATISTICS - how confident the numbers are entitled to be
 * ===========================================================================
 *
 *  THE PROBLEM THIS FIXES, WHICH IS AN OVERCLAIM WE WERE ALREADY MAKING
 *    The evaluation harness reports:
 *
 *        true positives   7
 *        false positives  0
 *        precision        100.0%
 *
 *    "100%" is a point estimate from SEVEN observations, and it is presented
 *    as though it were a property of the detector. It is not. It is one
 *    sample, and a small one.
 *
 *    The right question is not "what was the rate" but "what rates are
 *    CONSISTENT with having seen 7 out of 7". The answer is a wide range, and
 *    a security tool that quotes the top of that range as its accuracy is
 *    doing the same thing it criticises a model for: stating a confident
 *    number without evidence proportional to the confidence.
 *
 *  ===========================================================================
 *  WHY NOT THE OBVIOUS FORMULA
 *  ===========================================================================
 *    The textbook interval is the Wald, or normal approximation:
 *
 *        p +/- z * sqrt( p(1-p) / n )
 *
 *    It is what most people reach for, and it is wrong exactly where this
 *    project needs it. With p = 1 (every prediction correct):
 *
 *        sqrt( 1 * 0 / n ) = 0
 *
 *    so the interval is [1, 1]. Seven correct answers out of seven, and the
 *    formula reports absolute certainty with zero width. It collapses at
 *    p = 0 the same way, and at small n it happily produces bounds below 0
 *    or above 1, which are not probabilities.
 *
 *    A perfect score is precisely the case a detector will most often be in
 *    on a small corpus, so the failure is not an edge case here, it is the
 *    normal case.
 *
 *  ===========================================================================
 *  THE WILSON SCORE INTERVAL
 *  ===========================================================================
 *    Wilson (1927) inverts the test rather than approximating the estimate.
 *    Instead of asking "given p-hat, what values are nearby", it asks "for
 *    which true values of p would observing p-hat not be surprising", and
 *    solves that inequality for p.
 *
 *    Writing p-hat = x/n and z for the normal quantile:
 *
 *                  p-hat + z^2/(2n)            z            /  p-hat(1-p-hat)     z^2   \
 *        centre =  ----------------    half = -------- sqrt| ---------------- + ------- |
 *                    1 + z^2/n                1 + z^2/n     \        n           4n^2  /
 *
 *        interval = centre +/- half
 *
 *    Two properties fall out of that, and both matter here:
 *
 *      IT NEVER COLLAPSES.  The z^2/(2n) term in the numerator pulls the
 *                           centre away from the boundary, so 7 out of 7
 *                           gives a centre near 0.82 rather than 1.0, and a
 *                           real width around it.
 *
 *      IT STAYS IN [0,1].   The bounds are the roots of a quadratic in p that
 *                           cannot leave the unit interval, so no clamping is
 *                           needed to keep the answer a probability.
 *
 *    The effect on this project's own numbers:
 *
 *        7 of 7   ->  95% CI [0.646, 1.000]     "at least 65%", not "100%"
 *        70 of 70 ->  95% CI [0.948, 1.000]     the same score, ten times the
 *                                               evidence, a far stronger claim
 *
 *    That comparison is the argument for a larger corpus, stated in numbers
 *    rather than as an intuition that more cases would be better.
 *
 *  WHY THE LOWER BOUND IS WHAT GETS USED ELSEWHERE
 *    L.5 ranks findings by the probability a detector is right. Using the
 *    point estimate would let a detector with one lucky observation outrank
 *    one with a hundred solid ones. The lower bound is pessimistic in
 *    proportion to ignorance: it rises as evidence accumulates, so a detector
 *    earns its ranking rather than claiming it.
 *
 *    This is the same idea as the lower confidence bound used to rank items
 *    by rating when some have very few votes, and the same instinct as an
 *    upper confidence bound in bandit problems, with the sign flipped because
 *    here optimism is the dangerous direction.
 */

/**
 * Normal quantiles for the confidence levels this project uses.
 *
 * A table rather than an inverse normal CDF: three levels are needed, the
 * values are standard, and a hand-rolled approximation of the inverse error
 * function would be a source of quiet inaccuracy in exchange for generality
 * nothing asks for.
 */
const Z: Record<number, number> = {
  0.8: 1.2815515655446004,
  0.9: 1.6448536269514722,
  0.95: 1.959963984540054,
  0.99: 2.5758293035489004,
};

export interface Interval {
  /** x / n, the naive rate. Reported, but never used for a decision. */
  point: number;
  lower: number;
  upper: number;
  /** Observations behind it, so a reader can judge the width themselves. */
  n: number;
  confidence: number;
}

/**
 * The Wilson score interval for a proportion.
 *
 * @param successes how many times it was right
 * @param trials    how many times it was asked
 */
export function wilson(
  successes: number,
  trials: number,
  confidence = 0.95,
): Interval {
  if (!Number.isFinite(successes) || !Number.isFinite(trials) || trials < 0)
    throw new Error("wilson: successes and trials must be finite, trials >= 0");
  if (successes < 0 || successes > trials)
    throw new Error("wilson: successes must be between 0 and trials");

  const z = Z[confidence];
  if (z === undefined)
    throw new Error(
      `wilson: no quantile for confidence ${confidence}. Use one of ${Object.keys(Z).join(", ")}.`,
    );

  // NO OBSERVATIONS MEANS NO INFORMATION, AND THE INTERVAL SAYS SO.
  //   [0, 1] is the whole range: the rate could be anything. Returning 0, or
  //   1, or NaN would each be a claim, and there is nothing here to claim
  //   from. Note the contrast with the harness in eval/2, which scores a
  //   detector that FOUND nothing at zero - that is a measurement of a
  //   detector that ran, not an absence of measurement.
  if (trials === 0) {
    return { point: 0, lower: 0, upper: 1, n: 0, confidence };
  }

  const n = trials;
  const p = successes / n;
  const z2 = z * z;

  const denominator = 1 + z2 / n;
  const centre = (p + z2 / (2 * n)) / denominator;
  const half =
    (z / denominator) * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n));

  return {
    point: p,
    // The arithmetic keeps these inside [0,1], so the clamp is belt and
    // braces against floating point drift at the boundaries rather than a
    // correction for the formula.
    lower: Math.max(0, centre - half),
    upper: Math.min(1, centre + half),
    n,
    confidence,
  };
}

/**
 * The pessimistic estimate: what the rate is at least, with the given
 * confidence.
 *
 * This is the number to rank on. It punishes small samples automatically,
 * which is what stops one lucky observation outranking a hundred solid ones.
 */
export function lowerBound(
  successes: number,
  trials: number,
  confidence = 0.95,
): number {
  return wilson(successes, trials, confidence).lower;
}

/**
 * A point estimate that behaves sensibly with almost no data.
 *
 * (x + 1/2) / (n + 1), the Jeffreys posterior mean under a Beta(1/2, 1/2)
 * prior.
 *
 * WHY NOT JUST x/n
 *   With n = 0 it is 0/0. With x = n it is exactly 1, and a probability of
 *   exactly 1 propagates through a product as "certain", which is a claim no
 *   finite sample can support. Both are cases this code meets constantly,
 *   because a new detector starts with no observations at all.
 *
 * WHY BETA(1/2, 1/2) RATHER THAN THE UNIFORM BETA(1, 1)
 *   The uniform prior, giving (x+1)/(n+2), is Laplace's rule and is the more
 *   familiar choice. It pulls harder toward 1/2, which is a strong opinion:
 *   it says a detector is probably a coin flip until shown otherwise.
 *
 *   Jeffreys is the non-informative prior for a proportion - it is invariant
 *   under reparameterisation, so it does not smuggle in a scale-dependent
 *   assumption - and it pulls more gently. For a detector that is genuinely
 *   near-perfect, which the deterministic ones are, that is the better
 *   default.
 */
export function smoothedRate(successes: number, trials: number): number {
  return (successes + 0.5) / (trials + 1);
}

/** Format an interval for a report. */
export function formatInterval(interval: Interval, digits = 1): string {
  const pct = (v: number) => `${(v * 100).toFixed(digits)}%`;
  if (interval.n === 0) return "no observations";
  return `${pct(interval.point)} (${Math.round(interval.confidence * 100)}% CI ${pct(interval.lower)} to ${pct(interval.upper)}, n=${interval.n})`;
}
