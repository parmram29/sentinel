/**
 * The evaluation harness itself (eval/1 and eval/2).
 *
 * WHY THE SCOREKEEPER NEEDS ITS OWN TESTS
 *   Every accuracy claim Sentinel makes comes out of this code. A bug here
 *   does not produce a wrong answer that somebody notices - it produces a
 *   confident number that is wrong, which is worse, because the whole point
 *   of measuring was to stop guessing.
 *
 *   The last group is the one that matters most: a detector that finds
 *   nothing must not score well. There is a defensible-sounding argument
 *   that a tool reporting zero findings has made zero mistakes and therefore
 *   has perfect precision. Accepting it would mean the highest score in this
 *   system belongs to a function that returns an empty array.
 */
import { describe, expect, it } from "vitest";
import { judge, summarise, LINE_TOLERANCE } from "../../eval/metrics.js";
import { loadCorpus } from "../../eval/corpus.js";
import { scanForSecrets } from "../03-detect/secret.js";
import type { Case } from "../../eval/corpus.js";
import type { Finding } from "../../types.js";

const finding = (over: Partial<Finding> = {}): Finding => ({
  finding: "something",
  domain: "SQL Injection",
  severity: "High",
  remediation: "fix it",
  cwe: "CWE-89",
  lineStart: 10,
  lineEnd: 10,
  ...over,
});

let caseCounter = 0;
const kase = (labels: Case["labels"]): Case => ({
  // Unique, because summarise refuses duplicate names - two cases sharing
  // one would resolve to the same judgement and be counted alike.
  name: `case-${++caseCounter}`,
  source: "",
  labels,
  clean: labels.length === 0,
});

const label = (over: Partial<Case["labels"][0]> = {}) => ({
  cwe: "CWE-89",
  line: 10,
  detector: "model" as const,
  note: "",
  ...over,
});

describe("eval/2 matching a finding to a label", () => {
  it("counts a hit on the same CWE and line", () => {
    const j = judge(kase([label()]), [finding()]);
    expect(j.truePositives).toBe(1);
    expect(j.falsePositives).toBe(0);
    expect(j.falseNegatives).toBe(0);
  });

  it("allows the finding to sit a few lines off", () => {
    // A reviewer can reasonably place a finding on the assignment or on the
    // statement that uses it. Both are the same finding.
    const j = judge(kase([label({ line: 10 })]), [
      finding({ lineStart: 10 + LINE_TOLERANCE }),
    ]);
    expect(j.truePositives).toBe(1);
  });

  it("does not count the right CWE somewhere else in the file", () => {
    // Otherwise a tool that guessed a file's theme would score as if it had
    // located the flaw.
    const j = judge(kase([label({ line: 10 })]), [finding({ lineStart: 400 })]);
    expect(j.truePositives).toBe(0);
    expect(j.falsePositives).toBe(1);
    expect(j.falseNegatives).toBe(1);
  });

  it("does not count the right line with the wrong CWE", () => {
    // Otherwise "something is wrong here" scores as a hit, which rewards
    // vagueness.
    const j = judge(kase([label({ cwe: "CWE-89" })]), [
      finding({ cwe: "CWE-79" }),
    ]);
    expect(j.truePositives).toBe(0);
  });

  it("accepts a finding with no line, on CWE alone", () => {
    const j = judge(kase([label()]), [finding({ lineStart: undefined })]);
    expect(j.truePositives).toBe(1);
  });

  it("treats a finding with no CWE as unmatched", () => {
    const j = judge(kase([label()]), [finding({ cwe: undefined })]);
    expect(j.truePositives).toBe(0);
    expect(j.falsePositives).toBe(1);
  });
});

describe("eval/2 one label can only be claimed once", () => {
  it("scores a repeated finding as one hit and one false positive", () => {
    // Otherwise saying the same thing four times is a scoring strategy.
    const j = judge(kase([label()]), [finding(), finding(), finding()]);
    expect(j.truePositives).toBe(1);
    expect(j.falsePositives).toBe(2);
  });

  it("gives the label to the better-located of two reports", () => {
    const j = judge(kase([label({ line: 10 })]), [
      finding({ lineStart: 12 }),
      finding({ lineStart: 10 }),
    ]);
    expect(j.truePositives).toBe(1);
    // The one that survives as spurious is the further-away report.
    expect(j.spurious[0].lineStart).toBe(12);
  });
});

describe("eval/2 clean files", () => {
  it("counts any finding on a clean file as a false positive", () => {
    const j = judge(kase([]), [finding()]);
    expect(j.falsePositives).toBe(1);
    expect(j.truePositives).toBe(0);
  });

  it("is perfectly quiet when there is nothing to say", () => {
    const j = judge(kase([]), []);
    expect(j.falsePositives).toBe(0);
    expect(j.falseNegatives).toBe(0);
  });
});

describe("eval/2 the summary refuses to flatter", () => {
  it("scores a detector that finds nothing at zero, not one", () => {
    // THE TEST THIS FILE EXISTS FOR.
    //   "Nothing it reported was wrong" is technically true of a function
    //   that reports nothing, and calling that precision 1.0 would make the
    //   best-scoring detector in the system one that does no work.
    const cases = [kase([label()]), kase([label()])];
    const judgements = cases.map((c) => judge(c, []));
    const m = summarise(judgements, cases);

    expect(m.precision).toBe(0);
    expect(m.recall).toBe(0);
    expect(m.f1).toBe(0);
  });

  it("does not let perfect recall hide terrible precision", () => {
    // A tool that reports every possible finding on every line has perfect
    // recall. F1 is harmonic precisely so that cannot look good.
    const c = kase([label()]);
    const noise = Array.from({ length: 99 }, (_, i) =>
      finding({ lineStart: 1000 + i }),
    );
    const m = summarise([judge(c, [finding(), ...noise])], [c]);

    expect(m.recall).toBe(1);
    expect(m.precision).toBeCloseTo(0.01, 3);
    expect(m.f1).toBeLessThan(0.05);
  });

  it("computes precision, recall and F1 the standard way", () => {
    // tp 3, fp 1, fn 1  ->  p 0.75, r 0.75, f1 0.75
    const cases = [kase([label(), label({ line: 20 })]), kase([label()])];
    const judgements = [
      {
        caseName: cases[0].name,
        truePositives: 3,
        falsePositives: 1,
        falseNegatives: 1,
        missed: [],
        spurious: [],
        matched: [],
      },
    ];
    const m = summarise(judgements, cases);

    expect(m.precision).toBeCloseTo(0.75, 5);
    expect(m.recall).toBeCloseTo(0.75, 5);
    expect(m.f1).toBeCloseTo(0.75, 5);
  });

  it("counts how many clean files were left alone", () => {
    const cases = [kase([]), kase([]), kase([label()])];
    const judgements = [
      judge(cases[0], []),
      judge(cases[1], [finding()]),
      judge(cases[2], [finding()]),
    ];
    const m = summarise(judgements, cases);

    expect(m.cleanFilesTotal).toBe(2);
    expect(m.cleanFilesQuiet).toBe(1);
  });
});

describe("eval/1 the corpus is intact", () => {
  it("loads, and every file is labelled", async () => {
    // loadCorpus throws if a file has no label entry or a label names a file
    // that is gone. Either would silently stop a case being measured.
    const cases = await loadCorpus();
    expect(cases.length).toBeGreaterThanOrEqual(20);
    expect(cases.some((c) => c.clean)).toBe(true);
    expect(cases.some((c) => !c.clean)).toBe(true);
  });

  it("substitutes placeholders, so the detectors see real shapes", async () => {
    const cases = await loadCorpus();
    const aws = cases.find((c) => c.name === "aws-config.js")!;

    expect(aws.source).not.toContain("__AWS_KEY__");
    expect(scanForSecrets(aws.source).length).toBeGreaterThan(0);
  });

  it("keeps line numbers correct through substitution", async () => {
    // A placeholder is replaced in place, on its own line. If substitution
    // shifted lines, every label in the corpus would be silently wrong.
    const cases = await loadCorpus();
    const aws = cases.find((c) => c.name === "aws-config.js")!;
    const [found] = scanForSecrets(aws.source);

    expect(found.lineStart).toBe(aws.labels[0].line);
  });
});

describe("eval/3 the deterministic detectors do not regress", () => {
  // THE REGRESSION FLOOR.
  //   A benchmark run once measures the day it was run. This runs on every
  //   push, so a change that makes detection worse fails CI rather than
  //   being discovered later by somebody comparing two reports.
  //
  //   The floor is deliberately below the current score. It is a floor, not
  //   a target: raising it every time the number improves turns an honest
  //   guard into a ratchet that eventually blocks legitimate work.
  it("scores at least 0.9 precision and 0.9 recall on secrets", async () => {
    const cases = (await loadCorpus()).map((c) => ({
      ...c,
      labels: c.labels.filter((l) => l.detector === "secret"),
    }));

    const judgements = cases.map((c) =>
      judge(c, scanForSecrets(c.source, { sourceLabel: c.name })),
    );
    const m = summarise(judgements, cases);

    expect(m.precision).toBeGreaterThanOrEqual(0.9);
    expect(m.recall).toBeGreaterThanOrEqual(0.9);
  });

  it("stays silent on every clean file", async () => {
    // Precision can absorb one noisy file. This cannot: a false positive on
    // a lockfile or a README is the failure that gets a scanner switched off.
    const cases = (await loadCorpus()).filter((c) => c.clean);
    const noisy = cases.filter(
      (c) => scanForSecrets(c.source, { sourceLabel: c.name }).length > 0,
    );

    expect(noisy.map((c) => c.name)).toEqual([]);
  });
});

describe("eval/2 the scorekeeper refuses to guess", () => {
  it("throws rather than mis-attribute two cases with the same name", () => {
    // Judgements are matched to cases by name. Two cases sharing one would
    // both resolve to the first judgement, and a noisy file would be
    // reported as quiet because a different file of that name was.
    const a: Case = { name: "same", source: "", labels: [], clean: true };
    const b: Case = { name: "same", source: "", labels: [], clean: true };

    expect(() => summarise([judge(a, []), judge(b, [finding()])], [a, b])).toThrow(
      /Duplicate case name/,
    );
  });
});

/**
 * The evaluation loop's failure and concurrency behaviour (added after two
 * real runs went wrong in different ways).
 *
 * These test the CONTRACT the loop relies on rather than reaching into
 * scripts/, which is a CLI entry point. The loop is proven end to end by
 * running it against a mock provider; what is pinned here is the
 * classification it branches on, because that is the part a future change to
 * errors.ts could silently break.
 */
describe("eval loop: what counts as worth giving up on", () => {
  it("treats an exhausted quota as fatal, not as something to retry", async () => {
    // The real message, from a run that hit it halfway through 100 files and
    // then made 51 more doomed calls.
    const { classifyAuditError, RECOVERABLE } = await import("../06-ai/errors.js");
    const err = Object.assign(
      new Error("403 The free quota has been exhausted."),
      { status: 403 },
    );

    const { kind } = classifyAuditError(err, "qwen-plus");
    expect(["auth", "quota"]).toContain(kind);
    expect(RECOVERABLE).not.toContain(kind);
  });

  it("does not treat a malformed response as fatal", async () => {
    // The abort must never fire on the shape failures that recover on their
    // own, or a run would give up on a provider that is merely being untidy.
    const { classifyAuditError } = await import("../06-ai/errors.js");
    const err = Object.assign(new Error("Model returned a malformed report."), {
      status: 400,
    });
    expect(classifyAuditError(err, "qwen-plus").kind).toBe("request");
  });

  it("does not treat a network blip as fatal", async () => {
    const { classifyAuditError } = await import("../06-ai/errors.js");
    const err = Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });
    expect(["network", "unknown"]).toContain(
      classifyAuditError(err, "qwen-plus").kind,
    );
  });
});
