/**
 * ===========================================================================
 *  FLIPPER PROTOCOL SURFACE - what a reader exposes without valid credentials
 * ===========================================================================
 *
 *  WHAT THIS IS, AND WHY IT STOPS WHERE IT STOPS
 *    Passive observation of an access-control exchange gives you the outer
 *    state machine (protocol type, UID, which block gets authenticated) but
 *    not the inner one - everything after authentication is encrypted and
 *    stays that way from here. This module does not attempt to break
 *    encryption. It characterizes the ATTACK SURFACE: the states and
 *    transitions reachable without valid credentials, which is the
 *    reconnaissance phase of a pentest, automated. See
 *    docs/flipper-v1-signal-intelligence.md for how this fits the rest of
 *    the signal-intelligence layer.
 *
 *  RESUME(flipper-vuln-corpus) KNOWN
 *    KNOWN_VULNS_BY_PROTOCOL is a small, hand-picked starter table (one
 *    entry, Mifare Classic, matching the reference already in the
 *    engineering write-up this module implements). Growing it into
 *    something a real assessment should cite needs the same rigor
 *    rules.ts already requires for its rule pack - authoritative
 *    references only - not a growing pile of blog posts.
 *
 *  EDIT THIS FILE WHEN
 *    - a new protocol's known vulnerabilities need adding to the table,
 *    - or the attack-surface scoring weights need revisiting against
 *      measured data, the same way risk.ts documents its own constants.
 */
import { detectTimingOracle, type TimingOracleResult } from "./timing";

export interface KnownVuln {
  id: string;
  title: string;
  cwe?: string;
  references: { title: string; url: string }[];
}

const KNOWN_VULNS_BY_PROTOCOL: Record<string, KnownVuln[]> = {
  "Mifare Classic": [
    {
      id: "MIFARE-CLASSIC-CRYPTO1",
      title:
        "Crypto1, the cipher protecting sector keys, is broken - a key is " +
        "recoverable from a handful of observed authentication exchanges.",
      cwe: "CWE-327",
      references: [
        {
          title: "Nohl et al., \"Reverse-Engineering a Cryptographic RFID Tag\" (2008)",
          url: "https://www.usenix.org/legacy/event/sec08/tech/full_papers/nohl/nohl.pdf",
        },
      ],
    },
  ],
};

export function knownVulnerabilitiesFor(protocol: string): KnownVuln[] {
  return KNOWN_VULNS_BY_PROTOCOL[protocol] ?? [];
}

export interface LockoutAttempt {
  at: number;
  accepted: boolean;
}

export interface LockoutBehavior {
  maxAttempts: number | "unlimited";
  lockoutDurationS: number | "permanent" | "none";
}

// A reader with no lockout ever refuses a run of consecutive failures. One
// with a lockout eventually goes quiet (no further denial, not an accept)
// for a stretch, then resumes - the gap between the last denial and the
// next attempt's response is the lockout duration.
const CONSECUTIVE_FAILURES_BEFORE_SUSPECTED_UNLIMITED = 20;

export class LockoutTracker {
  private readonly attempts: LockoutAttempt[] = [];

  record(accepted: boolean, at = Date.now()): void {
    this.attempts.push({ at, accepted });
  }

  assess(): LockoutBehavior {
    if (this.attempts.length === 0) {
      return { maxAttempts: "unlimited", lockoutDurationS: "none" };
    }

    let consecutiveFailures = 0;
    let maxConsecutiveFailures = 0;
    let lockoutGapMs: number | null = null;

    for (let i = 0; i < this.attempts.length; i++) {
      const attempt = this.attempts[i];
      if (attempt.accepted) {
        consecutiveFailures = 0;
        continue;
      }
      consecutiveFailures++;
      maxConsecutiveFailures = Math.max(maxConsecutiveFailures, consecutiveFailures);

      const next = this.attempts[i + 1];
      if (!next) continue;
      const gapMs = next.at - attempt.at;
      // A gap much larger than the typical inter-attempt spacing, right
      // after a run of failures, is read as the lockout window - not proof,
      // a signal worth reporting with its own number attached.
      const typicalGapMs = this.typicalGapMs(i);
      if (typicalGapMs > 0 && gapMs > typicalGapMs * 5) {
        lockoutGapMs = lockoutGapMs === null ? gapMs : Math.min(lockoutGapMs, gapMs);
      }
    }

    if (lockoutGapMs !== null) {
      return {
        maxAttempts: maxConsecutiveFailures,
        lockoutDurationS: Math.round(lockoutGapMs / 1000),
      };
    }

    if (maxConsecutiveFailures >= CONSECUTIVE_FAILURES_BEFORE_SUSPECTED_UNLIMITED) {
      return { maxAttempts: "unlimited", lockoutDurationS: "none" };
    }

    return { maxAttempts: maxConsecutiveFailures || "unlimited", lockoutDurationS: "none" };
  }

  private typicalGapMs(uptoIndex: number): number {
    const gaps: number[] = [];
    for (let i = Math.max(0, uptoIndex - 5); i < uptoIndex; i++) {
      gaps.push(this.attempts[i + 1].at - this.attempts[i].at);
    }
    if (gaps.length === 0) return 0;
    return gaps.reduce((a, b) => a + b, 0) / gaps.length;
  }
}

export interface ReaderAssessment {
  protocol: string;
  uidLeakage: TimingOracleResult | null;
  lockoutBehavior: LockoutBehavior;
  knownVulnerabilities: KnownVuln[];
  attackSurfaceScore: number;
}

// Heuristic, documented weights - not a calibrated risk model. Each factor
// is independently visible in the returned assessment, so nobody has to
// trust the single number without being able to see what produced it.
function scoreAttackSurface(a: Omit<ReaderAssessment, "attackSurfaceScore">): number {
  let score = 0;
  score += a.knownVulnerabilities.length * 30;
  if (a.uidLeakage?.isOracle) score += 20;
  if (a.lockoutBehavior.maxAttempts === "unlimited") score += 25;
  if (a.lockoutBehavior.lockoutDurationS === "none") score += 10;
  return Math.max(0, Math.min(100, score));
}

export function assessReader(
  protocol: string,
  opts: {
    validUidTimingsUs?: number[];
    invalidUidTimingsUs?: number[];
    lockout?: LockoutTracker;
  } = {},
): ReaderAssessment {
  const uidLeakage =
    opts.validUidTimingsUs && opts.invalidUidTimingsUs
      ? detectTimingOracle(opts.validUidTimingsUs, opts.invalidUidTimingsUs)
      : null;

  const lockoutBehavior = opts.lockout?.assess() ?? { maxAttempts: "unlimited", lockoutDurationS: "none" } as LockoutBehavior;
  const knownVulnerabilities = knownVulnerabilitiesFor(protocol);

  const base = { protocol, uidLeakage, lockoutBehavior, knownVulnerabilities };
  return { ...base, attackSurfaceScore: scoreAttackSurface(base) };
}
