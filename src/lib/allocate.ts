/**
 * ===========================================================================
 *  L.6  ALLOCATION - which files to audit when the budget cannot cover them
 * ===========================================================================
 *
 *  THE SITUATION
 *    A pull request changes fifteen files. The remaining monthly budget pays
 *    for nine of them. Which nine?
 *
 *    What the code does today is take them in the order they arrive and stop
 *    when the budget refuses. That is arbitrary: the order is whatever the
 *    diff happened to list, so the deciding factor is alphabetical.
 *
 *    A 40-line configuration file with a committed credential and a
 *    2,000-line vendored library cost very different amounts and are worth
 *    very different amounts, and arrival order knows about neither.
 *
 *  ===========================================================================
 *  THIS IS THE 0/1 KNAPSACK PROBLEM
 *  ===========================================================================
 *    Items with a weight and a value, a sack with a capacity, maximise value
 *    without exceeding capacity, and each item is taken whole or not at all.
 *
 *        maximise    sum over i of  v_i * x_i
 *        subject to  sum over i of  w_i * x_i  <=  C
 *        where       x_i in {0, 1}
 *
 *    Here: w_i is the estimated cost in tokens, v_i is the expected value of
 *    auditing that file, C is what the budget will still allow.
 *
 *    "0/1" is not a detail. A file cannot be half audited - a model given
 *    the first 60% of a file will confidently report on code it cannot see
 *    the rest of - so the fractional relaxation, where the greedy
 *    value-per-weight rule is provably optimal, does not apply.
 *
 *  ---------------------------------------------------------------------------
 *  WHY NOT GREEDY, WHICH IS WHAT MOST PEOPLE WOULD WRITE
 *  ---------------------------------------------------------------------------
 *    Sort by value per token, take from the top while it fits. It is one line
 *    and it is usually fine, which is what makes it dangerous.
 *
 *    It has no bound on how bad it can be. Capacity 100, and two items:
 *
 *        A   weight   1   value   2      ratio 2.0
 *        B   weight 100   value 100      ratio 1.0
 *
 *    Greedy takes A for its better ratio, then B no longer fits, and stops
 *    with a value of 2 out of an available 100. It captured 2% of what was
 *    there, and nothing about the result announces that it went wrong.
 *
 *    Scaled up, that is a budget spent on a dozen tiny files while the one
 *    that mattered was skipped. The dynamic program below is exact, and on
 *    the sizes involved here - tens of files - it costs microseconds.
 *
 *  ---------------------------------------------------------------------------
 *  THE ALGORITHM
 *  ---------------------------------------------------------------------------
 *    Standard dynamic program. best[c] is the greatest value achievable with
 *    capacity exactly c or less.
 *
 *        for each item i:
 *          for c from C down to w_i:
 *            best[c] = max( best[c], best[c - w_i] + v_i )
 *
 *    THE DESCENDING INNER LOOP IS THE WHOLE CORRECTNESS ARGUMENT. Iterating
 *    upward would let best[c - w_i] already include item i, so the same item
 *    could be taken twice - which silently solves the UNBOUNDED knapsack
 *    instead, a different problem with a different and wrong answer. It is
 *    a one-character difference and it does not throw.
 *
 *    Complexity is O(n * C) time and O(C) space for the values, plus O(n * C)
 *    bits for the reconstruction table. With costs quantised to a coarse unit
 *    (see below) C stays small.
 *
 *  ---------------------------------------------------------------------------
 *  QUANTISATION, AND WHY IT IS SAFE HERE
 *  ---------------------------------------------------------------------------
 *    The dynamic program needs integer weights. Token counts are already
 *    integers but can run to tens of thousands, which would make C large for
 *    no benefit, since the cost estimate is itself approximate.
 *
 *    So costs are divided into units and ROUNDED UP. Rounding up means the
 *    plan never claims to fit something that does not, which is the only
 *    direction that matters: the alternative is a plan that overruns the
 *    budget it was built to respect.
 *
 *  ===========================================================================
 *  WHERE THE VALUE ESTIMATE COMES FROM, STATED HONESTLY
 *  ===========================================================================
 *    The algorithm is exact given its inputs. The value input is a heuristic,
 *    and it is the weak part of this file.
 *
 *    Knowing the true value of auditing a file requires auditing it, which is
 *    the thing being rationed. So value is estimated from what is knowable
 *    beforehand: what the free deterministic detectors already found in it,
 *    and what kind of file it is.
 *
 *    That estimate is defensible but it is an estimate, and no amount of
 *    exactness in the optimiser improves it. Saying so is better than
 *    presenting a knapsack solution as though the whole answer were rigorous.
 */

export interface Candidate<T> {
  item: T;
  /** Estimated cost, in tokens. */
  cost: number;
  /** Estimated value of auditing it. Any positive scale; only ratios matter. */
  value: number;
}

export interface Allocation<T> {
  chosen: T[];
  skipped: T[];
  totalCost: number;
  totalValue: number;
}

/**
 * Choose the highest-value subset that fits.
 *
 * @param unit tokens per unit of capacity. Larger is faster and coarser.
 */
export function allocate<T>(
  candidates: Array<Candidate<T>>,
  capacity: number,
  unit = 500,
): Allocation<T> {
  const empty: Allocation<T> = {
    chosen: [],
    skipped: candidates.map((c) => c.item),
    totalCost: 0,
    totalValue: 0,
  };

  if (capacity <= 0 || candidates.length === 0) return empty;

  // ROUNDED UP, so a plan never claims something fits when it does not.
  const weight = candidates.map((c) => Math.max(1, Math.ceil(c.cost / unit)));
  const C = Math.floor(capacity / unit);

  if (C <= 0) return empty;

  const n = candidates.length;

  // best[c] = greatest value achievable within capacity c.
  const best = new Float64Array(C + 1);

  // take[i][c] = was item i taken in the best solution for capacity c.
  // A bit per cell rather than storing subsets, so reconstruction is exact
  // without the memory a naive table would need.
  const take: Uint8Array[] = Array.from({ length: n }, () => new Uint8Array(C + 1));

  for (let i = 0; i < n; i++) {
    const w = weight[i];
    const v = candidates[i].value;
    if (w > C) continue; // cannot fit at any capacity

    // DESCENDING. See the note above: ascending solves a different problem.
    for (let c = C; c >= w; c--) {
      const withItem = best[c - w] + v;
      if (withItem > best[c]) {
        best[c] = withItem;
        take[i][c] = 1;
      }
    }
  }

  // Walk the decisions back to recover which items were chosen.
  const chosenIndices: number[] = [];
  let c = C;
  for (let i = n - 1; i >= 0; i--) {
    if (take[i][c] === 1) {
      chosenIndices.push(i);
      c -= weight[i];
    }
  }

  const chosenSet = new Set(chosenIndices);

  return {
    // Restored to input order: the caller asked about files, and a plan that
    // reorders them for no reason is harder to read against the diff.
    chosen: candidates.filter((_, i) => chosenSet.has(i)).map((x) => x.item),
    skipped: candidates.filter((_, i) => !chosenSet.has(i)).map((x) => x.item),
    totalCost: candidates
      .filter((_, i) => chosenSet.has(i))
      .reduce((sum, x) => sum + x.cost, 0),
    totalValue: candidates
      .filter((_, i) => chosenSet.has(i))
      .reduce((sum, x) => sum + x.value, 0),
  };
}

/**
 * The greedy alternative, kept for comparison rather than for use.
 *
 * Exported so a test can demonstrate the gap on the adversarial case in the
 * notes above. A claim that one algorithm beats another is worth more when
 * the loser is present and losing.
 */
export function allocateGreedy<T>(
  candidates: Array<Candidate<T>>,
  capacity: number,
): Allocation<T> {
  const ordered = [...candidates]
    .map((c, i) => ({ c, i }))
    .sort((a, b) => b.c.value / b.c.cost - a.c.value / a.c.cost);

  const chosen = new Set<number>();
  let used = 0;
  for (const { c, i } of ordered) {
    if (used + c.cost <= capacity) {
      chosen.add(i);
      used += c.cost;
    }
  }

  return {
    chosen: candidates.filter((_, i) => chosen.has(i)).map((x) => x.item),
    skipped: candidates.filter((_, i) => !chosen.has(i)).map((x) => x.item),
    totalCost: used,
    totalValue: candidates
      .filter((_, i) => chosen.has(i))
      .reduce((s, x) => s + x.value, 0),
  };
}

export interface FileSignals {
  path: string;
  /** Characters, from which the token cost is estimated. */
  bytes: number;
  /** Findings the free deterministic detectors already produced. */
  deterministicHits?: number;
  /** Whether this pull request touched it. */
  inChangedCode?: boolean;
}

/**
 * Estimate the value of auditing one file.
 *
 * A HEURISTIC. Knowing the real answer means auditing the file, which is the
 * resource being rationed, so this uses only what is free to know first.
 *
 *   A deterministic hit is the strongest signal available. A file already
 *   known to contain a committed credential is a file where somebody was
 *   careless, and carelessness clusters.
 *
 *   Size contributes sub-linearly. A file twice as long does not hold twice
 *   the vulnerabilities - it usually holds more boilerplate - and a linear
 *   term would let one vendored bundle dominate the plan.
 *
 *   Vendored, generated and lockfile paths are heavily discounted. Nobody
 *   wrote them, so nobody will fix a finding in them, and the dependency
 *   scanner already covers lockfiles for free.
 */
export function estimateValue(file: FileSignals): number {
  const path = file.path.toLowerCase();

  if (/(^|\/)(node_modules|vendor|dist|build|\.min\.)/.test(path)) return 0.05;
  if (/(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum)$/.test(path))
    return 0.1;

  // Square root, so size matters but cannot dominate.
  let value = Math.sqrt(Math.max(1, file.bytes) / 1000);

  // The one signal that is evidence rather than guesswork.
  if (file.deterministicHits) value *= 1 + file.deterministicHits;

  if (file.inChangedCode) value *= 1.5;

  // Files that tend to concentrate security decisions.
  if (/(auth|login|session|token|crypt|password|secret|admin|payment)/.test(path))
    value *= 1.6;

  return value;
}

/** Tokens, roughly, for a payload of this many characters. */
export function estimateCost(bytes: number): number {
  return Math.ceil(bytes / 4);
}

/** Plan a set of files against a token budget. */
export function planAudit(
  files: FileSignals[],
  tokenBudget: number,
): Allocation<FileSignals> {
  return allocate(
    files.map((f) => ({
      item: f,
      cost: estimateCost(f.bytes),
      value: estimateValue(f),
    })),
    tokenBudget,
  );
}
