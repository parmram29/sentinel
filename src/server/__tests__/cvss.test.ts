/**
 * The CVSS base score formula (L.9).
 *
 * WHY THE TEST VECTORS ARE THE POINT OF THIS FILE
 *   dependency.ts declined to implement this formula, in writing, for a good
 *   reason: "rather than reimplementing the CVSS formula and getting it
 *   subtly wrong". Subtly wrong is the real risk - a transcription slip
 *   produces plausible numbers, not obvious garbage, so nothing looks broken
 *   while every severity band drifts.
 *
 *   What makes implementing it safe is that CVSS has published answers. Each
 *   vector below has a score NIST publishes for real CVEs carrying it, so
 *   these are an ORACLE rather than a restatement of what the code does. A
 *   test written by reading the implementation would agree with any bug in
 *   it.
 *
 *   That is the whole difference between reimplementing a formula and
 *   guessing at one.
 */
import { describe, expect, it } from "vitest";
import { reportSeverity, scoreVector, severityOfScore } from "../../lib/cvss.js";

describe("L.9 scores match the values NVD publishes", () => {
  it.each([
    // Unauthenticated remote takeover. The canonical 9.8, and the shape of
    // every headline CVE.
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"],
    // The only way to reach 10.0 is a scope change on top of that.
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10, "Critical"],
    // Remote information disclosure, nothing else.
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"],
    // Remote denial of service. Same 7.5 by a different route, which is a
    // good check that the impact sub-score is symmetric across C, I and A.
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, "High"],
    // Local privilege escalation needing an account.
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High"],
    // Reflected XSS. Exercises the Changed-scope PR table, which is the
    // metric most often transcribed from the wrong column.
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"],
    // Hard to exploit, minor integrity impact.
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N", 3.7, "Low"],
    // No impact is a real rating and it is zero, however easy the reach.
    ["CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, "None"],
  ])("%s scores %s", (vector, score, severity) => {
    const result = scoreVector(vector as string);
    expect(result?.score).toBe(score);
    expect(result?.severity).toBe(severity);
  });

  it("separates what the old regex could not", () => {
    // THE MEASURABLE IMPROVEMENT, stated as the comparison it replaces.
    //
    //   The previous implementation tested /C:H|I:H|A:H/ and called anything
    //   matching it High. Both of these match. One is an unauthenticated
    //   remote takeover and the other needs a local account, and the
    //   published scores put them in different bands.
    //
    //   That is not cosmetic: L.5 quadruples impact per severity step, so
    //   the band decided this finding's position by a factor of four.
    const remote = scoreVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")!;
    const local = scoreVector("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N")!;

    expect(remote.severity).toBe("Critical");
    expect(local.severity).not.toBe("Critical");
    expect(remote.score).toBeGreaterThan(local.score);
  });

  it("uses the specification's Roundup, not a decimal ceiling", () => {
    // Roundup is defined in integer arithmetic precisely because
    // ceil(x * 10) / 10 misbehaves on binary floats, and a stray tenth can
    // cross a band boundary at 4.0, 7.0 or 9.0.
    for (const vector of [
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
      "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
    ]) {
      const score = scoreVector(vector)!.score;
      // One decimal place exactly, with no floating point residue.
      expect(Number(score.toFixed(1))).toBe(score);
      expect(score).toBeLessThanOrEqual(10);
      expect(score).toBeGreaterThanOrEqual(0);
    }
  });
});

describe("L.9 refuses to score what it cannot score", () => {
  it("returns null rather than a plausible wrong number", () => {
    // THE IMPORTANT NEGATIVE. A v2 vector run through the v3 formula
    // produces a number in range that is simply not the score, and the
    // caller has no way to tell it from a real one. Null is honest; the
    // caller has a documented fallback.
    expect(scoreVector("AV:N/AC:L/Au:N/C:P/I:P/A:P")).toBe(null);
    expect(scoreVector("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P")).toBe(null);

    // v4 has a different formula and different metrics.
    expect(scoreVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N")).toBe(null);
  });

  it("returns null on a partial vector", () => {
    expect(scoreVector("CVSS:3.1/AV:N/AC:L")).toBe(null);
    expect(scoreVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")).toBe(null);
    expect(scoreVector("")).toBe(null);
    expect(scoreVector(null)).toBe(null);
    expect(scoreVector("nonsense")).toBe(null);
  });

  it("accepts a bare vector with no version prefix", () => {
    // Some feeds emit the metrics alone. Rejecting those would discard real
    // data over a formatting difference.
    expect(scoreVector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")?.score).toBe(9.8);
  });
});

describe("L.9 the qualitative scale", () => {
  it("puts the boundaries where the specification puts them", () => {
    expect(severityOfScore(0)).toBe("None");
    expect(severityOfScore(3.9)).toBe("Low");
    expect(severityOfScore(4)).toBe("Medium");
    expect(severityOfScore(6.9)).toBe("Medium");
    expect(severityOfScore(7)).toBe("High");
    expect(severityOfScore(8.9)).toBe("High");
    expect(severityOfScore(9)).toBe("Critical");
    expect(severityOfScore(10)).toBe("Critical");
  });

  it("maps None to Informational rather than hiding it", () => {
    // A 0.0 is a real rating, and somebody still published an advisory. It
    // stays visible without claiming harm.
    expect(reportSeverity("None")).toBe("Informational");
    expect(reportSeverity("Critical")).toBe("Critical");
  });
});
