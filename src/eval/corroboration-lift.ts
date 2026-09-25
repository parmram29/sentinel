
import { corroborate, type CorroborationTier } from "../lib/corroborate.js";
import { lowerBound } from "../lib/statistics.js";
import type { Finding } from "../types.js";


export interface JudgedCase {
  findings: Finding[];
  
  isReal: (f: Finding) => boolean;
}

export interface LiftBucket {
  bucket: "uncorroborated" | CorroborationTier;
  real: number;
  total: number;
  
  rate: number;
  
  lowerBound: number;
}

export interface TierVerdict {
  tier: CorroborationTier;
  
  margin: number;
  justified: boolean;
  reason: string;
}

export interface CorroborationLift {
  baseline: LiftBucket; 
  tiers: LiftBucket[]; 
  verdicts: TierVerdict[];
  
  anyJustified: boolean;
}


export const MIN_TIER_SAMPLES = 8;

function bucketOf(rate: { real: number; total: number }, name: LiftBucket["bucket"]): LiftBucket {
  return {
    bucket: name,
    real: rate.real,
    total: rate.total,
    rate: rate.total === 0 ? 0 : rate.real / rate.total,
    lowerBound: rate.total === 0 ? 0 : lowerBound(rate.real, rate.total),
  };
}


export function measureCorroborationLift(cases: JudgedCase[]): CorroborationLift {
  const tally: Record<LiftBucket["bucket"], { real: number; total: number }> = {
    uncorroborated: { real: 0, total: 0 },
    "same-input": { real: 0, total: 0 },
    "different-input": { real: 0, total: 0 },
  };

  for (const c of cases) {
    const marks = corroborate(c.findings);
    c.findings.forEach((f, i) => {
      const key: LiftBucket["bucket"] = marks[i] ? marks[i]!.tier : "uncorroborated";
      tally[key].total++;
      if (c.isReal(f)) tally[key].real++;
    });
  }

  const baseline = bucketOf(tally.uncorroborated, "uncorroborated");
  const tiers: LiftBucket[] = [
    bucketOf(tally["same-input"], "same-input"),
    bucketOf(tally["different-input"], "different-input"),
  ];

  const verdicts: TierVerdict[] = tiers.map((t) => {
    const tier = t.bucket as CorroborationTier;
    if (t.total < MIN_TIER_SAMPLES) {
      return {
        tier,
        margin: t.lowerBound - baseline.rate,
        justified: false,
        reason: `only ${t.total} corroborated finding(s) (need ${MIN_TIER_SAMPLES}) - not measured yet, keep the multiplier at 1.0`,
      };
    }
    const margin = t.lowerBound - baseline.rate;
    const justified = margin > 0;
    return {
      tier,
      margin,
      justified,
      reason: justified
        ? `corroborated rate LB ${(t.lowerBound * 100).toFixed(1)}% clears the uncorroborated ${(baseline.rate * 100).toFixed(1)}% - the multiplier is earned`
        : `corroborated rate LB ${(t.lowerBound * 100).toFixed(1)}% does not clear the uncorroborated ${(baseline.rate * 100).toFixed(1)}% - no measurable lift, multiplier should be 1.0`,
    };
  });

  return {
    baseline,
    tiers,
    verdicts,
    anyJustified: verdicts.some((v) => v.justified),
  };
}
