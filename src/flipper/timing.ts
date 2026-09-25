/**
 * ===========================================================================
 *  FLIPPER TIMING - relay-attack detection from NFC round-trip time
 * ===========================================================================
 *
 *  RESUME(flipper-timing-firmware) BLOCKED
 *    TimingBaseline and detectTimingOracle are the software layer: given a
 *    round-trip time in microseconds, they say whether it is consistent with
 *    the learned baseline or looks like a relay. Producing that microsecond
 *    figure needs a firmware-side change - USB jitter alone is 2-8ms, two
 *    orders of magnitude too coarse for the ~50us precision relay detection
 *    needs, so the round trip has to be timestamped on the Flipper itself
 *    (DWT->CYCCNT in the ST25R3916 IRQ handler) and only the computed result
 *    sent over USB. That firmware patch is proposed, NOT built or flashed,
 *    in docs/flipper-v1-signal-intelligence.md - it needs the real device to
 *    verify, which this development environment does not have.
 *
 *  EDIT THIS FILE WHEN
 *    - the firmware plugin is flashed and reporting real round-trip figures,
 *      at which point TimingBaseline needs a test against a real capture,
 *    - or the MAD threshold (3.5, Iglewicz & Hoaglin 1993) needs revisiting
 *      against measured false-positive data.
 */
const SPEED_OF_LIGHT_M_PER_US = 299.792;

export type TimingVerdict =
  | { verdict: "learning"; samples: number; needed: number }
  | { verdict: "normal"; roundTripUs: number; baselineMedianUs: number }
  | {
      verdict: "relay_suspected";
      roundTripUs: number;
      baselineMedianUs: number;
      excessUs: number;
      estimatedRelayDistanceM: number;
      confidence: number;
    };

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

// Modified Z-score threshold of 3.5 (Iglewicz & Hoaglin, 1993). MAD is used
// instead of standard deviation because one glitched legitimate read (card
// at an angle, reader momentarily busy) must not corrupt the baseline.
const MODIFIED_Z_THRESHOLD = 3.5;
const MAD_SCALE = 1.4826;

export class TimingBaseline {
  private readonly samples: number[] = [];
  private readonly minSamples: number;

  constructor(minSamples = 20) {
    this.minSamples = minSamples;
  }

  addSample(roundTripUs: number): void {
    this.samples.push(roundTripUs);
  }

  isReady(): boolean {
    return this.samples.length >= this.minSamples;
  }

  private threshold(): number {
    const med = median(this.samples);
    const deviations = this.samples.map((s) => Math.abs(s - med));
    const mad = median(deviations);
    return med + MODIFIED_Z_THRESHOLD * MAD_SCALE * mad;
  }

  assess(roundTripUs: number): TimingVerdict {
    if (!this.isReady())
      return { verdict: "learning", samples: this.samples.length, needed: this.minSamples };

    const baselineMedianUs = median(this.samples);
    const cutoff = this.threshold();

    if (roundTripUs <= cutoff) return { verdict: "normal", roundTripUs, baselineMedianUs };

    const excessUs = roundTripUs - baselineMedianUs;
    const estimatedRelayDistanceM = Math.round((excessUs * SPEED_OF_LIGHT_M_PER_US) / 2);
    const span = Math.max(cutoff - baselineMedianUs, 1);

    return {
      verdict: "relay_suspected",
      roundTripUs,
      baselineMedianUs,
      excessUs,
      estimatedRelayDistanceM,
      confidence: Math.max(0, Math.min(1, (roundTripUs - cutoff) / span)),
    };
  }
}

export interface OracleObservation {
  validUidResponseTimeUs: number;
  invalidUidResponseTimeUs: number;
}

export interface TimingOracleResult {
  detected: boolean;
  validUidResponseTimeUs: number;
  invalidUidResponseTimeUs: number;
  differenceUs: number;
  isOracle: boolean;
}

// A reader that takes a measurably different time to reject an invalid UID
// than a valid one with the wrong key is leaking whether the UID exists -
// a timing oracle. Compares against the spread of valid-UID samples so the
// threshold adapts to that reader's own jitter rather than a fixed constant.
export function detectTimingOracle(
  validSamplesUs: number[],
  invalidSamplesUs: number[],
): TimingOracleResult {
  const validMedian = median(validSamplesUs);
  const invalidMedian = median(invalidSamplesUs);
  const deviations = validSamplesUs.map((s) => Math.abs(s - validMedian));
  const mad = median(deviations) || 1;
  const differenceUs = invalidMedian - validMedian;
  const isOracle = Math.abs(differenceUs) > 3 * MAD_SCALE * mad;

  return {
    detected: true,
    validUidResponseTimeUs: validMedian,
    invalidUidResponseTimeUs: invalidMedian,
    differenceUs,
    isOracle,
  };
}
