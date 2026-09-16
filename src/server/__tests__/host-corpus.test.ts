/**
 * The host detector corpus (EVAL 3).
 *
 * WHY THIS TEST EARNS ITS PLACE
 *   It is the regression guard on the host detector's measured accuracy. If a
 *   change to posture.ts (3.17) starts flagging a clean case, or stops
 *   flagging a labelled one, the corpus notices here rather than in a report
 *   somebody reads three weeks later. And it keeps DETECTOR_EVIDENCE.host - the
 *   number the ranking uses - in step with what the corpus actually measures,
 *   so the constant can never quietly drift from the evidence behind it.
 */
import { describe, expect, it } from "vitest";
import { loadHostCorpus, runHostCorpus } from "../../eval/host-corpus.js";
import { DETECTOR_EVIDENCE } from "../../lib/risk.js";

describe("EVAL 3 the host corpus is well-formed", () => {
  it("has both bad and clean cases, and the clean half is substantial", async () => {
    const corpus = await loadHostCorpus();
    const clean = corpus.filter((c) => c.clean);
    expect(corpus.length).toBeGreaterThanOrEqual(12);
    // The clean cases are the more valuable half; keep them at least a third.
    expect(clean.length * 3).toBeGreaterThanOrEqual(corpus.length);
  });

  it("anchors every expected finding to an external rule", async () => {
    // The honesty of the score is that the answer key is not this project's
    // opinion. Every label must cite a CIS number or another external ref.
    const corpus = await loadHostCorpus();
    for (const c of corpus)
      for (const label of c.expected)
        expect(label.cis, `${c.name} label "${label.match}" has no external anchor`).toBeTruthy();
  });
});

describe("EVAL 3 the host detector scores clean against its corpus", () => {
  it("reports no false positives and no false negatives", async () => {
    // Not "high precision" - exact. The corpus is small enough that any miss or
    // spurious finding is a real defect to look at, not sampling noise.
    const r = await runHostCorpus();
    const offenders = r.judgements
      .filter((j) => j.falsePositives || j.falseNegatives)
      .map((j) => j.name);
    expect(offenders, `cases with FP/FN: ${offenders.join(", ")}`).toEqual([]);
    expect(r.precision).toBe(1);
    expect(r.recall).toBe(1);
  });

  it("keeps DETECTOR_EVIDENCE.host in step with the measurement", async () => {
    // The ranking uses this constant. If posture.ts changes what it finds, the
    // measured evidence moves, and this fails until src/lib/risk.ts is updated
    // to match - which is exactly the discipline that stops a hand-tuned number.
    const r = await runHostCorpus();
    expect(DETECTOR_EVIDENCE.host).toEqual(r.evidence);
  });
});
