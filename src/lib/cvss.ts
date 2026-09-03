/**
 * ===========================================================================
 *  L.9  CVSS - the published formula, instead of a regex that guessed at it
 * ===========================================================================
 *
 *  WHAT THIS REPLACES, IN ITS OWN WORDS
 *    dependency.ts carried this admission:
 *
 *      "A CVSS v3 vector string, not a number. The score is not in it - it
 *       is computed from it - so rather than reimplementing the CVSS formula
 *       and getting it subtly wrong, the attack-vector and impact metrics
 *       stand in for a rough band."
 *
 *    That was the right call at the time and it was costing accuracy. The
 *    stand-in read `C:H|I:H|A:H` as High, so a local privilege escalation
 *    needing an existing account scored the same as an unauthenticated
 *    remote takeover. In the published formula those are 7.8 and 9.8, and
 *    the severity scale puts them in different bands.
 *
 *    It matters beyond the label. L.5 ranks by expected loss, and impact
 *    QUADRUPLES per severity step, so a band chosen by regex moved a
 *    finding's position by a factor of four.
 *
 *  WHY IMPLEMENTING IT IS SAFE NOW WHEN IT WAS NOT THEN
 *    The formula is published, fixed, and arithmetic - CVSS v3.1
 *    specification, section 7.1 - and it is checkable against scores NIST
 *    publishes for real CVEs. The test beside this file scores vectors whose
 *    NVD values are known, so "getting it subtly wrong" is a thing that
 *    fails a test rather than a thing nobody notices.
 *
 *    That is the whole difference. Reimplementing a formula with no oracle
 *    is a gamble; reimplementing one with published answers to check against
 *    is just work.
 *
 *  SCOPE, DELIBERATELY
 *    Base score only. Temporal and environmental metrics describe a
 *    particular deployment - is there a patch, how exposed is this host -
 *    and this tool is reading a lockfile. It does not know those, and
 *    inventing them would be worse than omitting them.
 *
 *  EDIT THIS FILE WHEN
 *    - CVSS v4 vectors start appearing in OSV and NVD data
 */

/** The five bands, from the specification's qualitative severity scale. */
export type CvssSeverity = "None" | "Low" | "Medium" | "High" | "Critical";

export interface CvssScore {
  /** 0.0 to 10.0, rounded the way the specification rounds. */
  score: number;
  severity: CvssSeverity;
  /** The version the vector declared, when it declared one. */
  version: string | null;
  vector: string;
}

/**
 * Metric weights, verbatim from the specification's tables.
 *
 * PR IS TWO TABLES, NOT ONE, and that is the subtlety most reimplementations
 * miss: privileges are worth more to an attacker when the scope changes,
 * because they reach beyond the vulnerable component.
 */
const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_UNCHANGED: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

/**
 * The specification's Roundup, which is NOT Math.ceil to one decimal.
 *
 *   Roundup(4.02) is 4.1, and so is Roundup(4.002). Floating point is the
 *   reason the spec defines it in integer arithmetic at all: computing
 *   ceil(x * 10) / 10 on a value that is 4.000000000000001 in binary gives
 *   4.1 where the answer is 4.0, and that single tenth can cross a band
 *   boundary at 4.0, 7.0 or 9.0.
 */
function roundUp(value: number): number {
  const scaled = Math.round(value * 100000);
  if (scaled % 10000 === 0) return scaled / 100000;
  return (Math.floor(scaled / 10000) + 1) / 10;
}

/** The qualitative scale, section 5. */
export function severityOfScore(score: number): CvssSeverity {
  if (score <= 0) return "None";
  if (score < 4) return "Low";
  if (score < 7) return "Medium";
  if (score < 9) return "High";
  return "Critical";
}

/**
 * Parse a vector string into its metrics.
 *
 * Tolerant about the prefix: NVD emits "CVSS:3.1/AV:N/...", some feeds emit
 * the metrics alone, and rejecting the second would discard real data for a
 * formatting difference.
 */
function metricsOf(vector: string): {
  metrics: Record<string, string>;
  version: string | null;
} {
  const metrics: Record<string, string> = {};
  let version: string | null = null;

  for (const part of vector.trim().split("/")) {
    const [key, value] = part.split(":");
    if (!key || !value) continue;
    if (key.toUpperCase() === "CVSS") {
      version = value;
      continue;
    }
    metrics[key.toUpperCase()] = value.toUpperCase();
  }

  return { metrics, version };
}

/**
 * Score a CVSS v3.x base vector.
 *
 * Returns null rather than a number when the vector is not one this can
 * score - missing metrics, or a v2 or v4 vector. A wrong score is worse than
 * no score here, because the caller has a documented fallback and no way to
 * tell a confident answer from a fabricated one.
 */
export function scoreVector(vector: string | null | undefined): CvssScore | null {
  if (!vector) return null;

  const { metrics, version } = metricsOf(vector);

  // v3.0 and v3.1 share this formula. v2 and v4 do not, and pretending
  // otherwise would produce a plausible number that is simply not the score.
  if (version && !version.startsWith("3")) return null;

  const scope = metrics.S;
  if (scope !== "U" && scope !== "C") return null;

  const av = AV[metrics.AV];
  const ac = AC[metrics.AC];
  const pr = (scope === "C" ? PR_CHANGED : PR_UNCHANGED)[metrics.PR];
  const ui = UI[metrics.UI];
  const c = CIA[metrics.C];
  const i = CIA[metrics.I];
  const a = CIA[metrics.A];

  if ([av, ac, pr, ui, c, i, a].some((m) => m === undefined)) return null;

  // Impact Sub-Score, then Impact. The Changed branch is the awkward one and
  // it is transcribed rather than simplified, so it can be compared against
  // the specification line by line.
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const exploitability = 8.22 * av * ac * pr * ui;

  // "If Impact <= 0 the Base Score is 0" - a vulnerability that affects
  // nothing scores nothing, however easy it is to reach.
  const score =
    impact <= 0
      ? 0
      : roundUp(
          Math.min(scope === "U" ? impact + exploitability : 1.08 * (impact + exploitability), 10),
        );

  return { score, severity: severityOfScore(score), version, vector: vector.trim() };
}

/** The five severities the report schema permits, from a CVSS band. */
export function reportSeverity(severity: CvssSeverity): string {
  switch (severity) {
    case "Critical":
      return "Critical";
    case "High":
      return "High";
    case "Medium":
      return "Medium";
    case "Low":
      return "Low";
    default:
      // A CVSS 0.0 is a real rating and means "no impact", but this tool
      // reports advisories somebody bothered to publish. Informational keeps
      // it visible without claiming harm.
      return "Informational";
  }
}
