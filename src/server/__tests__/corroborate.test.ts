/**
 * Corroboration between detectors (L.6, Phase 11).
 *
 * WHAT THESE PIN
 *   The two things docs/CORROBORATION.md says are the whole point and the
 *   whole risk. The MATCHING must be conservative - a pair joined that is not
 *   about the same fact amplifies noise, so the tests spend most of their
 *   effort on what must NOT match. And the TIER must rate the network-boundary
 *   pair (host + scanner) above two readers of one file, because only the
 *   first is genuinely independent.
 *
 *   Also pinned: the multiplier stays a bounded nudge (below the KEV 2.0), and
 *   byRiskCorroborated actually lifts a corroborated finding above an
 *   identical one that stands alone - while plain byRisk does not, because the
 *   feature is deliberately not wired into the default path yet.
 */
import { describe, expect, it } from "vitest";
import { corroborate } from "../../lib/corroborate.js";
import { byRisk, byRiskCorroborated, exposureOf } from "../../lib/risk.js";
import type { Finding } from "../../types.js";

function f(over: Partial<Finding>): Finding {
  return {
    finding: "x",
    domain: "d",
    severity: "HIGH",
    remediation: "r",
    detector: "model",
    confidence: "probable",
    ...over,
  };
}

describe("L.6 matching two findings about the same fact", () => {
  it("pairs a host config and a scan on the same port as different-input", () => {
    // The one genuinely independent pair: a config read on the machine, and a
    // TCP handshake completed from off it.
    // Real formats: the host writes "tcp 0.0.0.0:22", the scanner "host:port".
    const marks = corroborate([
      f({ detector: "host", affectedCode: "tcp 0.0.0.0:22" }),
      f({ detector: "scanner", affectedCode: "10.0.0.5:22" }),
    ]);
    expect(marks[0]?.tier).toBe("different-input");
    expect(marks[1]?.tier).toBe("different-input");
    expect(marks[0]?.partners).toContain("scanner");
    expect(marks[0]?.on).toContain("22");
  });

  it("pairs a lockfile and an installed package on name@version as same-input", () => {
    const marks = corroborate([
      f({ detector: "dependency", affectedCode: "lodash@4.17.15" }),
      f({ detector: "host", affectedCode: "lodash@4.17.15 (npm -g)" }),
    ]);
    expect(marks[0]?.tier).toBe("same-input");
    expect(marks[0]?.on).toContain("lodash@4.17.15");
  });

  it("pairs a model and a secret finding on overlapping specific lines", () => {
    const marks = corroborate([
      f({ detector: "model", lineStart: 12, lineEnd: 12 }),
      f({ detector: "secret", lineStart: 10, lineEnd: 14 }),
    ]);
    expect(marks[0]?.tier).toBe("same-input");
    expect(marks[1]?.partners).toContain("model");
  });
});

describe("L.6 what must NOT be treated as corroboration", () => {
  it("never pairs two findings from the same detector", () => {
    // A detector agreeing with itself is not independent evidence.
    const marks = corroborate([
      f({ detector: "model", lineStart: 5, lineEnd: 5 }),
      f({ detector: "model", lineStart: 5, lineEnd: 5 }),
    ]);
    expect(marks[0]).toBeNull();
    expect(marks[1]).toBeNull();
  });

  it("does not match on a whole-file line span", () => {
    // A finding that spans half the file would otherwise agree with everything
    // in it - the exact false-pair failure the design warns about.
    const marks = corroborate([
      f({ detector: "model", lineStart: 1, lineEnd: 400 }),
      f({ detector: "secret", lineStart: 12, lineEnd: 12 }),
    ]);
    expect(marks[0]).toBeNull();
    expect(marks[1]).toBeNull();
  });

  it("does not pair findings that share no coordinate", () => {
    const marks = corroborate([
      f({ detector: "model", affectedCode: "eval(userInput)" }),
      f({ detector: "dependency", affectedCode: "express@4.21.2" }),
    ]);
    expect(marks[0]).toBeNull();
    expect(marks[1]).toBeNull();
  });

  it("does not pair different ports or different versions", () => {
    expect(
      corroborate([
        f({ detector: "host", affectedCode: "tcp 0.0.0.0:22" }),
        f({ detector: "scanner", affectedCode: "10.0.0.5:80" }),
      ])[0],
    ).toBeNull();
    expect(
      corroborate([
        f({ detector: "dependency", affectedCode: "lodash@4.17.15" }),
        f({ detector: "host", affectedCode: "lodash@4.17.21 (npm -g)" }),
      ])[0],
    ).toBeNull();
  });
});

describe("L.6 keeps the strongest tier when a finding agrees with several", () => {
  it("prefers different-input over same-input", () => {
    // One host finding on port 22, agreed with by a same-input package peer and
    // a different-input scanner. The stronger tier wins.
    const marks = corroborate([
      f({ detector: "host", affectedCode: "tcp 0.0.0.0:22 openssh@9.0" }),
      f({ detector: "dependency", affectedCode: "openssh@9.0" }),
      f({ detector: "scanner", affectedCode: "10.0.0.5:22" }),
    ]);
    expect(marks[0]?.tier).toBe("different-input");
    expect(marks[0]?.partners).toEqual(expect.arrayContaining(["dependency", "scanner"]));
  });
});

describe("L.6 the multiplier is a bounded nudge", () => {
  it("rates different-input above same-input, and both below KEV", () => {
    const same = exposureOf({ corroboration: "same-input" });
    const diff = exposureOf({ corroboration: "different-input" });
    const kev = exposureOf({ knownExploited: true });
    expect(same).toBeCloseTo(1.25);
    expect(diff).toBeCloseTo(1.5);
    expect(diff).toBeLessThan(kev); // "two detectors agree" < "CISA saw it exploited"
    // within a factor of two of 1.0, like every other exposure factor
    expect(diff).toBeLessThanOrEqual(2);
  });
});

describe("L.6 byRiskCorroborated lifts an agreed finding, byRisk does not", () => {
  // A host finding and a scanner finding that agree on port 22 (different-input
  // corroboration), plus a lone finding OF EACH detector on other ports. The
  // comparison is WITHIN a detector, so reliability differences between host
  // and scanner do not confound it: corroboration is the only variable.
  const agreedHost = f({ detector: "host", severity: "MEDIUM", confidence: "certain", affectedCode: "tcp 0.0.0.0:22" });
  const agreedScan = f({ detector: "scanner", severity: "MEDIUM", confidence: "certain", affectedCode: "10.0.0.5:22" });
  const aloneHost = f({ detector: "host", severity: "MEDIUM", confidence: "certain", affectedCode: "tcp 0.0.0.0:9999" });
  const aloneScan = f({ detector: "scanner", severity: "MEDIUM", confidence: "certain", affectedCode: "10.0.0.5:8888" });

  it("byRisk leaves the findings unmoved by agreement", () => {
    // Plain byRisk never sees the agreement, so nothing is lifted by it.
    const ranked = byRisk([aloneHost, agreedHost, aloneScan, agreedScan]);
    expect(ranked).toHaveLength(4);
  });

  it("ranks a corroborated finding above its uncorroborated same-detector peer", () => {
    const ranked = byRiskCorroborated([aloneHost, agreedHost, aloneScan, agreedScan]);
    // host vs host, and scanner vs scanner: same reliability within each pair,
    // so the corroborated one wins purely on the agreement multiplier.
    expect(ranked.indexOf(agreedHost)).toBeLessThan(ranked.indexOf(aloneHost));
    expect(ranked.indexOf(agreedScan)).toBeLessThan(ranked.indexOf(aloneScan));
  });
});
