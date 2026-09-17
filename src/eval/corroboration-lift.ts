/**
 * ===========================================================================
 *  EVAL 5  CORROBORATION LIFT - does agreement actually predict truth?
 * ===========================================================================
 *
 *  THE QUESTION THIS ANSWERS, AND WHY IT GATES A FEATURE
 *    Phase 11 Step 1 built the mechanism: corroborate() finds findings that two
 *    independent detectors agree on, and exposureOf() carries a bounded
 *    multiplier (x1.25 same-input, x1.5 different-input). Step 2, from
 *    docs/CORROBORATION.md sec 6, is the measurement that decides whether that
 *    multiplier ships at all:
 *
 *      Are corroborated findings actually more often REAL than uncorroborated
 *      ones? If not, the multiplier belongs at 1.0 and the feature does not
 *      ship.
 *
 *    Writing that rule down is what stops corroboration becoming a feature that
 *    exists because it sounded clever. This file is the instrument; the verdict
 *    is whatever it measures, not what we hoped.
 *
 *  HOW IT MEASURES
 *    Over the labelled corpus, every reported finding is either REAL (it matched
 *    a ground-truth label, judge()'s `matched`) or a FALSE POSITIVE. Each
 *    finding is also either uncorroborated or corroborated at a tier
 *    (corroborate()). Bucket the findings, and the fraction real in each bucket
 *    is P(real | bucket), with a Wilson lower bound because the buckets are
 *    small.
 *
 *  THE SHIP RULE, STATED BEFORE THE NUMBERS
 *    A tier's multiplier is justified only when that tier's corroborated
 *    findings are measurably more reliable than the uncorroborated baseline -
 *    the corroborated rate's Wilson LOWER bound must clear the uncorroborated
 *    POINT rate. Anything less is not evidence, it is noise dressed as a lift,
 *    and the honest response is a multiplier of 1.0. Too few corroborated
 *    findings to tell (the likely outcome on a small corpus without a model
 *    run) is its own answer: "not yet", not "ship it".
 *
 *  IT NEEDS A CROSS-DETECTOR DATASET
 *    Corroboration is agreement BETWEEN detectors, so a deterministic-only run
 *    (secret + dependency + host) rarely produces any: those detectors seldom
 *    name the same coordinate. The measurement earns its number on a run that
 *    includes the model, whose line-level findings overlap the deterministic
 *    ones. On a dataset with no corroborated findings this reports exactly that,
 *    which is honest, not a failure.
 *
 *  EDIT THIS FILE WHEN
 *    - the ship rule changes (say it here first, then change the code), or a new
 *      corroboration tier is added.
 */
import { corroborate, type CorroborationTier } from "../lib/corroborate.js";
import { lowerBound } from "../lib/statistics.js";
import type { Finding } from "../types.js";

/** One case's findings, and which of them are real (matched a label). */
export interface JudgedCase {
  findings: Finding[];
  /** Identity test: true when this finding matched a ground-truth label. */
  isReal: (f: Finding) => boolean;
}

export interface LiftBucket {
  bucket: "uncorroborated" | CorroborationTier;
  real: number;
  total: number;
  /** real / total, or 0 when the bucket is empty. */
  rate: number;
  /** Wilson lower bound of the rate - the honest floor given the sample size. */
  lowerBound: number;
}

export interface TierVerdict {
  tier: CorroborationTier;
  /** The lower bound of the corroborated rate minus the baseline point rate. */
  margin: number;
  justified: boolean;
  reason: string;
}

export interface CorroborationLift {
  baseline: LiftBucket; // uncorroborated
  tiers: LiftBucket[]; // same-input, different-input
  verdicts: TierVerdict[];
  /** True only when at least one tier's multiplier is measurably justified. */
  anyJustified: boolean;
}

/**
 * Below this many corroborated findings in a tier, no honest verdict is
 * possible - the interval is too wide to separate signal from noise, so the
 * answer is "not measured yet", never "ship it".
 */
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

/**
 * Measure the lift across a judged corpus. Pure: hand it the findings and a
 * realness test per case, get back the buckets and the per-tier verdict.
 */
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
