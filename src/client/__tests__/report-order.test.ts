/**
 * The report panel's ranking (phase 10).
 *
 * WHAT THIS FILE IS FOR
 *   The panel switched from byGravity() to byRisk(). That is only worth
 *   doing if the two produce different answers on cases that matter, so this
 *   ranks the same findings both ways and shows where they disagree.
 *
 *   Asserting only the new order would prove the new function runs. Ranking
 *   both proves the change did something, which is a different claim and the
 *   one actually being made.
 */
import { describe, expect, it } from "vitest";
import { byGravity } from "../../lib/gravity";
import { byRisk, scoreFinding } from "../../lib/risk";
import type { Finding } from "../../types";

const f = (over: Partial<Finding>): Finding => ({
  finding: "something",
  domain: "Test",
  severity: "High",
  remediation: "fix it",
  detector: "model",
  confidence: "probable",
  ...over,
});

/** A committed credential, matched against a published issuer format. */
const verifiedKey = f({
  finding: "AWS access key committed",
  severity: "High",
  detector: "secret",
  confidence: "certain",
  cwe: "CWE-798",
});

/** The model's opinion, at the highest severity it can assign. */
const guessedInjection = f({
  finding: "possible SQL injection",
  severity: "Critical",
  detector: "model",
  confidence: "probable",
  cwe: "CWE-89",
});

describe("C8.6 the panel ranks by expected loss, not by the severity word", () => {
  it("puts the measured finding first, where the severity word would not", () => {
    // The whole case for the change, in one assertion. Sorting by the label
    // reads the model's guess first purely because it chose a bigger word.
    const input = [guessedInjection, verifiedKey];

    expect(byGravity(input)[0].finding).toBe("possible SQL injection");
    expect(byRisk(input)[0].finding).toBe("AWS access key committed");
  });

  it("does not simply prefer verified findings regardless of severity", () => {
    // Confidence discounts; it must not invert severity. A verified INFO is
    // still not the first thing anybody should read.
    const trivial = f({
      finding: "verbose header",
      severity: "Informational",
      detector: "secret",
      confidence: "certain",
    });

    expect(byRisk([trivial, guessedInjection])[0].finding).toBe(
      "possible SQL injection",
    );
  });

  it("orders within one severity, which the word alone cannot do", () => {
    // byGravity is stable, so four CRITICALs keep whatever order they
    // arrived in - which is the model's, not a considered one.
    const a = f({ finding: "a", severity: "Critical", detector: "model" });
    const b = f({
      finding: "b",
      severity: "Critical",
      detector: "secret",
      confidence: "certain",
    });

    expect(byGravity([a, b]).map((x) => x.finding)).toEqual(["a", "b"]);
    expect(byRisk([a, b]).map((x) => x.finding)).toEqual(["b", "a"]);
  });

  it("leaves the input array alone", () => {
    // The panel renders from this on every pass; sorting in place would
    // mutate the audit result it was handed.
    const input = [guessedInjection, verifiedKey];
    byRisk(input);
    expect(input[0].finding).toBe("possible SQL injection");
  });
});

describe("C8.6 every ranked finding can explain itself", () => {
  it("gives a sentence carrying the numbers behind the rank", () => {
    // A ranking a reader cannot interrogate is a ranking they will not
    // trust, and a HIGH above a CRITICAL looks like a bug without it.
    const { explanation, score } = scoreFinding(verifiedKey);

    expect(score).toBeGreaterThan(0);
    expect(explanation).toContain("P(real)");
    expect(explanation).toContain("secret");
    expect(explanation.length).toBeGreaterThan(20);
  });

  it("shows the model's measured record, not a confident-looking blank", () => {
    // WRITTEN WHEN THE MODEL HAD NO NUMBERS, AND UPDATED WHEN IT GOT SOME.
    //   This asserted "not yet measured", which was true until a paid
    //   100-file run produced 53 of 121. The interface has always had to
    //   avoid implying more confidence than the evidence supports; what
    //   changed is that there is now evidence to show.
    //
    //   Showing 53/121 is the honest version: a reader can see the model is
    //   right well under half the time it speaks, and weigh the finding
    //   accordingly.
    const { explanation } = scoreFinding(guessedInjection);
    expect(explanation).toContain("53/121 correct on the corpus");
    expect(explanation).not.toContain("not yet measured");
  });
});
