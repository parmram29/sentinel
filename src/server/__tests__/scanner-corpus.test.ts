/**
 * The network scanner corpus (EVAL 6).
 *
 * WHY THIS TEST EARNS ITS PLACE
 *   It is the regression guard on the scanner detector's measured accuracy. If
 *   a change to scan-parse.ts (3.14) starts flagging the clean case, or stops
 *   flagging a labelled one, the corpus notices here rather than in a report
 *   somebody reads three weeks later. And it keeps DETECTOR_EVIDENCE.scanner -
 *   the number the ranking uses - in step with what the corpus actually
 *   measures, so the constant can never quietly drift from the evidence
 *   behind it.
 */
import { describe, expect, it } from "vitest";
import { loadScannerCorpus, runScannerCorpus } from "../../eval/scanner-corpus.js";
import { DETECTOR_EVIDENCE } from "../../lib/risk.js";

describe("EVAL 6 the scanner corpus is well-formed", () => {
  it("has both bad and clean cases", async () => {
    const corpus = await loadScannerCorpus();
    const clean = corpus.filter((c) => c.clean);
    expect(corpus.length).toBeGreaterThanOrEqual(5);
    expect(clean.length).toBeGreaterThanOrEqual(1);
    expect(corpus.some((c) => !c.clean)).toBe(true);
  });

  it("anchors every expected finding to a CWE", async () => {
    // The honesty of the score is that the answer key is not this project's
    // opinion - it is just which service was deliberately started before
    // the capture, and scan-parse.ts's own port-to-CWE table is itself
    // anchored to each service's documented behaviour (see its own
    // comments for Redis/MongoDB/etc).
    const corpus = await loadScannerCorpus();
    for (const c of corpus)
      for (const label of c.expected)
        expect(label.cwe, `${c.name} label for port ${label.port} has no CWE`).toMatch(/^CWE-\d+$/);
  });
});

describe("EVAL 6 the scanner detector scores clean against its corpus", () => {
  it("reports no false positives and no false negatives", async () => {
    // Not "high precision" - exact. The corpus is small enough that any miss or
    // spurious finding is a real defect to look at, not sampling noise.
    const r = await runScannerCorpus();
    const offenders = r.judgements
      .filter((j) => j.falsePositives || j.falseNegatives)
      .map((j) => j.name);
    expect(offenders, `cases with FP/FN: ${offenders.join(", ")}`).toEqual([]);
    expect(r.precision).toBe(1);
    expect(r.recall).toBe(1);
  });

  it("keeps DETECTOR_EVIDENCE.scanner in step with the measurement", async () => {
    // The ranking uses this constant. If scan-parse.ts changes what it
    // finds, the measured evidence moves, and this fails until
    // src/lib/risk.ts is updated to match - the same discipline that
    // stops a hand-tuned number documented on DETECTOR_EVIDENCE.host.
    const r = await runScannerCorpus();
    expect(DETECTOR_EVIDENCE.scanner).toEqual(r.evidence);
  });
});
