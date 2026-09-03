/**
 * ===========================================================================
 *  C4.3  COST PREVIEW - what a batch would cost, before spending anything
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Derives every number the estimator strip shows: how many files are
 *    pending, how many tokens that is, what it would cost, and how many of
 *    them the remaining run budget actually covers.
 *
 *  WHY THIS IS DERIVED, NOT STORED
 *    Every value here is a pure function of files + spend + pricing. Storing
 *    them in state would mean keeping them in sync on every change, which is
 *    exactly the class of bug that produces a UI showing a stale total.
 *    Recomputing on render is cheap and cannot drift.
 *
 *  WHY IT IMPORTS FROM src/lib/estimate
 *    That module is shared with the SERVER. An estimate the user acts on and a
 *    limit the server enforces must not disagree - if the UI said "$0.80" and
 *    the server refused at a $1.00 cap, the user would be right to be
 *    confused. Sharing the module makes that class of bug impossible.
 *
 *  NON-OPERATORS
 *    Have no pricing at all, so `showCost` is false and the UI falls back to a
 *    plain file count. The batch still runs; the server's own budget stops it.
 */
import type { LoadedFile } from "../../types";
import {
  estimateCost,
  estimateInputTokens,
  type ModelRate,
} from "../../lib/estimate";

interface Pricing {
  rate: ModelRate;
  maxOutputTokens: number;
  runBudgetUsd: number;
}

export function useCostPreview(
  files: LoadedFile[],
  isOversized: (f: LoadedFile) => boolean,
  spentUsd: number,
  pricing: Pricing | null,
) {
  const pending = files.filter((f) => f.status !== "done" && !isOversized(f));
  const oversized = files.filter(isOversized);

  const showCost = pricing !== null;
  const rate = pricing?.rate ?? { input: 0, output: 0 };
  const maxOut = pricing?.maxOutputTokens ?? 4000;
  const runBudget = pricing?.runBudgetUsd ?? Infinity;

  const pendingTokens = pending.reduce(
    (n, f) => n + estimateInputTokens(f.content.length),
    0,
  );
  const pendingCost = pending.reduce(
    (n, f) => n + estimateCost(f.content.length, maxOut, rate),
    0,
  );
  const budgetLeft = Math.max(0, runBudget - spentUsd);

  /**
   * How many pending files the budget actually covers.
   *
   * Walks the queue accumulating worst-case cost and stops at the first file
   * that would cross the budget - the same order and the same arithmetic the
   * batch runner uses, so the number on the button matches what happens.
   */
  const affordable = !showCost
    ? pending.length
    : (() => {
        let sum = 0;
        let n = 0;
        for (const f of pending) {
          const c = estimateCost(f.content.length, maxOut, rate);
          if (spentUsd + sum + c > runBudget) break;
          sum += c;
          n++;
        }
        return n;
      })();

  return {
    pending,
    oversized,
    showCost,
    rate,
    maxOut,
    runBudget,
    pendingTokens,
    pendingCost,
    budgetLeft,
    affordable,
  };
}
