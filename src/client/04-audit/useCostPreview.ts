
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
