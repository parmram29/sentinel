/**
 * The detection rule corpus (EVAL 4).
 *
 * WHY THIS TEST EARNS ITS PLACE
 *   It is the regression guard on the SIEM rules' measured accuracy. If a change
 *   to detect.ts (3.26) starts firing on a clean stream, or stops firing on a
 *   labelled one, the corpus notices here rather than in a report somebody reads
 *   three weeks later. The clean cases - four failures, five spread beyond the
 *   window, two addresses each under the threshold - are the half that stops a
 *   detector becoming a tripwire, so they carry as much weight as the hits.
 */
import { describe, expect, it } from "vitest";
import { loadDetectCorpus, runDetectCorpus } from "../../eval/detect-corpus.js";

describe("EVAL 4 the detection corpus is well-formed", () => {
  it("has both firing and clean cases, and the clean half is substantial", async () => {
    const corpus = await loadDetectCorpus();
    const clean = corpus.filter((c) => c.clean);
    expect(corpus.length).toBeGreaterThanOrEqual(10);
    // The clean cases are the more valuable half; keep them at least a third.
    expect(clean.length * 3).toBeGreaterThanOrEqual(corpus.length);
  });

  it("anchors every expected detection to a MITRE ATT&CK technique", async () => {
    // The honesty of the score is that the answer key is not this project's
    // opinion. Every label must cite a technique id (T####), an external
    // catalogue, the same way the host corpus cites CIS.
    const corpus = await loadDetectCorpus();
    for (const c of corpus)
      for (const label of c.expected)
        expect(label.attack, `${c.name} label "${label.rule}" has no ATT&CK anchor`).toMatch(
          /^T\d{4}/,
        );
  });
});

describe("EVAL 4 the detection rules score clean against their corpus", () => {
  it("reports no false positives and no false negatives", async () => {
    // Not "high precision" - exact. The corpus is small enough that any miss or
    // spurious detection is a real defect to look at, not sampling noise.
    const r = await runDetectCorpus();
    const offenders = r.judgements
      .filter((j) => j.falsePositives || j.falseNegatives)
      .map((j) => j.name);
    expect(offenders, `cases with FP/FN: ${offenders.join(", ")}`).toEqual([]);
    expect(r.precision).toBe(1);
    expect(r.recall).toBe(1);
  });

  it("produces an honest Wilson lower bound, never above the point estimate", async () => {
    // A small corpus SHOULD yield a modest floor even at perfect precision -
    // that is the point of a lower bound, not a disappointment. It must be a
    // real probability and must sit at or below the precision it bounds.
    const r = await runDetectCorpus();
    expect(r.reliabilityLowerBound).toBeGreaterThan(0);
    expect(r.reliabilityLowerBound).toBeLessThanOrEqual(r.precision);
  });
});
