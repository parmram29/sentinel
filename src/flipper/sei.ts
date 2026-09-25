/**
 * ===========================================================================
 *  FLIPPER SEI - emitter fingerprinting from RSSI/LQI/frequency offset
 * ===========================================================================
 *
 *  RESUME(flipper-sei-live-feed) BLOCKED
 *    This module is the software layer only: it takes RfObservation values
 *    and tells you whether a signal's physical fingerprint matches a known
 *    emitter. It has no way to get those observations from a real device
 *    yet - the CC1101's RSSI/LQI/frequency-offset registers are exposed
 *    through the SubGHz app's own RPC extension (subghz.proto), which is not
 *    in src/flipper/proto/ (only flipper/system/storage/gui/app/desktop/
 *    property are there - the core RPC surface the V0.5 spike proved, not
 *    the per-app extensions). Getting subghz.proto from the exact Momentum
 *    build this project targets, and wiring an RpcSession method that
 *    subscribes to raw RF observations, is required before identify() sees
 *    real data. See docs/flipper-v1-signal-intelligence.md.
 *
 *  EDIT THIS FILE WHEN
 *    - the false-positive/threshold trade-off needs revisiting (CHI2_3_99),
 *    - or a live observation feed is wired in and this needs a real-data
 *      test to replace the synthetic-jitter ones in __tests__/sei.test.ts.
 */
export interface RfObservation {
  rssi: number;
  lqi: number;
  freqOffset: number;
}

export interface EmitterFingerprint {
  deviceId: string;
  observations: number;
  mean: [number, number, number];
  covariance: [[number, number, number], [number, number, number], [number, number, number]];
  lastSeen: number;
}

export type IdentificationResult =
  | { verdict: "KNOWN_EMITTER"; deviceId: string; distance: number; confidence: number }
  | { verdict: "UNKNOWN_EMITTER"; message: string; distance: number; confidence: number }
  | { verdict: "NO_REFERENCE" };

// Chi-squared threshold, 3 degrees of freedom, 99% confidence.
export const CHI2_3_99 = 11.345;

const MIN_OBSERVATIONS_TO_MATCH = 10;

interface RunningFingerprint {
  deviceId: string;
  n: number;
  mean: [number, number, number];
  m2: number[][];
  lastSeen: number;
}

// RSSI is signed dBm (typically negative), so the distance-invariant ratio
// has to normalize on magnitude - Math.max(rssi, 1) clamps every realistic
// negative dBm reading to 1, collapsing this feature into a duplicate of lqi
// and making the covariance matrix singular. abs() fixes that.
function vec(o: RfObservation): [number, number, number] {
  const ratio = o.lqi / Math.max(Math.abs(o.rssi), 1);
  return [ratio, o.lqi, o.freqOffset];
}

// Multivariate Welford update: tracks mean and the running sum-of-outer-products
// (m2) so covariance never needs the raw sample history in memory.
function updateRunning(fp: RunningFingerprint, x: [number, number, number]): void {
  fp.n += 1;
  const delta = x.map((v, i) => v - fp.mean[i]);
  for (let i = 0; i < 3; i++) fp.mean[i] += delta[i] / fp.n;
  const delta2 = x.map((v, i) => v - fp.mean[i]);
  for (let i = 0; i < 3; i++)
    for (let j = 0; j < 3; j++) fp.m2[i][j] += delta[i] * delta2[j];
}

function covarianceOf(fp: RunningFingerprint): number[][] {
  const denom = Math.max(fp.n - 1, 1);
  return fp.m2.map((row) => row.map((v) => v / denom));
}

function invert3x3(m: number[][]): number[][] | null {
  const [a, b, c] = m[0];
  const [d, e, f] = m[1];
  const [g, h, i] = m[2];

  const det = a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g);
  if (Math.abs(det) < 1e-9) return null;

  const invDet = 1 / det;
  return [
    [(e * i - f * h) * invDet, (c * h - b * i) * invDet, (b * f - c * e) * invDet],
    [(f * g - d * i) * invDet, (a * i - c * g) * invDet, (c * d - a * f) * invDet],
    [(d * h - e * g) * invDet, (b * g - a * h) * invDet, (a * e - b * d) * invDet],
  ];
}

function mahalanobis(delta: number[], invCov: number[][]): number {
  let d2 = 0;
  for (let i = 0; i < 3; i++) {
    let s = 0;
    for (let j = 0; j < 3; j++) s += invCov[i][j] * delta[j];
    d2 += delta[i] * s;
  }
  return d2;
}

// Heuristic 0-1 mapping from a Mahalanobis distance to a display confidence.
// Not a calibrated probability - the false-positive rate at this feature
// count (~5% at 95% CI with ~50 observations) means this is a triage signal
// for human review, never a basis for an automated block.
function confidenceFromDistance(d2: number, matched: boolean): number {
  if (matched) return Math.max(0, Math.min(1, 1 - d2 / CHI2_3_99));
  return Math.max(0, Math.min(1, (d2 - CHI2_3_99) / CHI2_3_99));
}

export class EmitterIdentifier {
  private readonly fingerprints = new Map<string, RunningFingerprint>();

  observe(deviceId: string, o: RfObservation, at = Date.now()): void {
    let fp = this.fingerprints.get(deviceId);
    if (!fp) {
      fp = {
        deviceId,
        n: 0,
        mean: [0, 0, 0],
        m2: [
          [0, 0, 0],
          [0, 0, 0],
          [0, 0, 0],
        ],
        lastSeen: at,
      };
      this.fingerprints.set(deviceId, fp);
    }
    updateRunning(fp, vec(o));
    fp.lastSeen = at;
  }

  fingerprintOf(deviceId: string): EmitterFingerprint | null {
    const fp = this.fingerprints.get(deviceId);
    if (!fp) return null;
    return {
      deviceId: fp.deviceId,
      observations: fp.n,
      mean: [...fp.mean] as [number, number, number],
      covariance: covarianceOf(fp) as EmitterFingerprint["covariance"],
      lastSeen: fp.lastSeen,
    };
  }

  identify(o: RfObservation): IdentificationResult {
    const x = vec(o);
    let best: { deviceId: string; d2: number } | null = null;

    for (const fp of this.fingerprints.values()) {
      if (fp.n < MIN_OBSERVATIONS_TO_MATCH) continue;
      const cov = covarianceOf(fp);
      const invCov = invert3x3(cov);
      if (!invCov) continue;
      const delta = x.map((v, i) => v - fp.mean[i]);
      const d2 = mahalanobis(delta, invCov);
      if (!best || d2 < best.d2) best = { deviceId: fp.deviceId, d2 };
    }

    if (!best) return { verdict: "NO_REFERENCE" };

    if (best.d2 > CHI2_3_99) {
      return {
        verdict: "UNKNOWN_EMITTER",
        message:
          `Signal matches protocol but NOT the physical fingerprint of ${best.deviceId}. ` +
          `Possible clone. Mahalanobis D^2=${best.d2.toFixed(2)} (threshold: ${CHI2_3_99}).`,
        distance: best.d2,
        confidence: confidenceFromDistance(best.d2, false),
      };
    }

    return {
      verdict: "KNOWN_EMITTER",
      deviceId: best.deviceId,
      distance: best.d2,
      confidence: confidenceFromDistance(best.d2, true),
    };
  }
}
