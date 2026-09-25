


const Z: Record<number, number> = {
  0.8: 1.2815515655446004,
  0.9: 1.6448536269514722,
  0.95: 1.959963984540054,
  0.99: 2.5758293035489004,
};

export interface Interval {
  
  point: number;
  lower: number;
  upper: number;
  
  n: number;
  confidence: number;
}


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
    
    
    
    lower: Math.max(0, centre - half),
    upper: Math.min(1, centre + half),
    n,
    confidence,
  };
}


export function lowerBound(
  successes: number,
  trials: number,
  confidence = 0.95,
): number {
  return wilson(successes, trials, confidence).lower;
}


export function smoothedRate(successes: number, trials: number): number {
  return (successes + 0.5) / (trials + 1);
}


export function formatInterval(interval: Interval, digits = 1): string {
  const pct = (v: number) => `${(v * 100).toFixed(digits)}%`;
  if (interval.n === 0) return "no observations";
  return `${pct(interval.point)} (${Math.round(interval.confidence * 100)}% CI ${pct(interval.lower)} to ${pct(interval.upper)}, n=${interval.n})`;
}
