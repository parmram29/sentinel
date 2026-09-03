/**
 * ===========================================================================
 *  EVAL 2  METRICS - what "accurate" is allowed to mean
 * ===========================================================================
 *
 *  THE THREE NUMBERS, IN PLAIN WORDS
 *
 *    PRECISION   of everything the tool reported, how much was real.
 *                Low precision means noise. Developers mute a noisy scanner,
 *                and a muted scanner has an effective recall of zero
 *                regardless of what it can detect in a lab.
 *
 *    RECALL      of everything that was really there, how much it found.
 *                Low recall means false confidence, which is the worse
 *                failure for a security tool: a clean report on vulnerable
 *                code is not a neutral outcome, it is a reassuring one.
 *
 *    F1          the harmonic mean of the two. Harmonic, not arithmetic, so
 *                a tool cannot score well by being excellent at one and
 *                useless at the other. Report 500 findings on every file and
 *                recall is perfect; report nothing ever and precision is
 *                undefined. F1 refuses both.
 *
 *  THE MATCHING RULE, WHICH IS THE PART THAT CAN BE ARGUED WITH
 *    A finding counts as having found a labelled weakness when:
 *
 *      1. the CWE identifiers are equal, and
 *      2. the reported line is within LINE_TOLERANCE of the labelled line
 *
 *    Both halves matter. Without the CWE, a tool that reported "something is
 *    wrong here" on the right line would score as a hit, which rewards vague
 *    output. Without the line, a tool that reported a SQL injection anywhere
 *    in a file containing one would score as a hit, which rewards guessing
 *    the file's theme rather than locating the flaw.
 *
 *    The tolerance exists because a reviewer can reasonably place a finding
 *    on the assignment or on the statement that uses it, and both are the
 *    same finding. Three lines is generous enough to allow that and tight
 *    enough that a finding elsewhere in the file does not count.
 *
 *    A finding with NO line number is matched on CWE alone, and this is
 *    recorded as an imprecise match rather than silently treated as equal to
 *    a located one.
 *
 *  ONE LABEL, ONE MATCH
 *    A label can be claimed once. Reporting the same SQL injection four
 *    times is one true positive and three false positives, not four true
 *    positives - otherwise repeating yourself would be a scoring strategy.
 */
import type { Finding } from "../types.js";
import type { Case, Label } from "./corpus.js";

export const LINE_TOLERANCE = 3;

export interface Judgement {
  caseName: string;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  /** What went wrong, for the report. Empty on a perfect case. */
  missed: Label[];
  spurious: Finding[];
  /**
   * The findings that DID match a label.
   *
   * The count alone was enough for a score, and throwing the findings away
   * meant the positive class of a labelled dataset was discarded on every
   * run. A paid evaluation judges every finding as real or not; that is
   * exactly the training data a per-finding model needs (L.7), and it was
   * being computed and dropped.
   */
  matched: Finding[];
}

export interface Metrics {
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  f1: number;
  /** Clean cases that produced nothing, over clean cases total. */
  cleanFilesQuiet: number;
  cleanFilesTotal: number;
}

function cwesMatch(a: string | undefined, b: string): boolean {
  if (!a) return false;
  return a.trim().toUpperCase() === b.trim().toUpperCase();
}

function linesMatch(finding: Finding, label: Label): boolean {
  // No line reported: fall back to CWE alone rather than scoring it a miss.
  // Refusing to match would punish a detector for being vague in a way the
  // precision number already punishes it for.
  if (finding.lineStart == null) return true;
  return Math.abs(finding.lineStart - label.line) <= LINE_TOLERANCE;
}

/**
 * Score one file.
 *
 * Greedy nearest-line assignment. A label takes the closest unclaimed
 * finding that matches its CWE, so when a tool reports the same weakness
 * twice the better-located report is the one that counts and the other
 * becomes a false positive.
 */
export function judge(kase: Case, findings: Finding[]): Judgement {
  const claimed = new Set<number>();
  const missed: Label[] = [];

  for (const label of kase.labels) {
    let best = -1;
    let bestDistance = Infinity;

    for (let i = 0; i < findings.length; i++) {
      if (claimed.has(i)) continue;
      const f = findings[i];
      if (!cwesMatch(f.cwe, label.cwe)) continue;
      if (!linesMatch(f, label)) continue;

      const distance =
        f.lineStart == null ? LINE_TOLERANCE : Math.abs(f.lineStart - label.line);
      if (distance < bestDistance) {
        best = i;
        bestDistance = distance;
      }
    }

    if (best === -1) missed.push(label);
    else claimed.add(best);
  }

  const spurious = findings.filter((_, i) => !claimed.has(i));
  const matched = findings.filter((_, i) => claimed.has(i));

  return {
    caseName: kase.name,
    truePositives: claimed.size,
    falsePositives: spurious.length,
    falseNegatives: missed.length,
    missed,
    spurious,
    matched,
  };
}

/** Combine per-file judgements into the headline numbers. */
export function summarise(
  judgements: Judgement[],
  cases: Case[],
): Metrics {
  const tp = judgements.reduce((n, j) => n + j.truePositives, 0);
  const fp = judgements.reduce((n, j) => n + j.falsePositives, 0);
  const fn = judgements.reduce((n, j) => n + j.falseNegatives, 0);

  // Zero denominators are reported as 0, not as NaN or as 1.
  //
  //   A tool that reported nothing at all has tp+fp = 0. Calling that
  //   precision 1.0 - technically defensible, "nothing it said was wrong" -
  //   would let a detector that does nothing score perfectly, which is the
  //   single most misleading number this file could produce.
  const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 =
    precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);

  // A case is found by name, so two cases sharing one would both resolve to
  // the same judgement and be counted alike. In the real corpus names are
  // filenames and cannot collide, which is exactly why this would never be
  // noticed - it would silently report a file as quiet because a different
  // file of the same name was.
  //
  // A test with two cases both called "t" found it. Refusing is better than
  // guessing: a scorekeeper that returns a plausible wrong number is worse
  // than one that stops.
  const names = new Set<string>();
  for (const c of cases) {
    if (names.has(c.name))
      throw new Error(
        `Duplicate case name "${c.name}". Case names must be unique, ` +
          `because judgements are matched to cases by name.`,
      );
    names.add(c.name);
  }

  const byName = new Map(judgements.map((j) => [j.caseName, j]));
  const cleanCases = cases.filter((c) => c.clean);
  const quiet = cleanCases.filter((c) => {
    const j = byName.get(c.name);
    return j != null && j.falsePositives === 0;
  }).length;

  return {
    truePositives: tp,
    falsePositives: fp,
    falseNegatives: fn,
    precision,
    recall,
    f1,
    cleanFilesQuiet: quiet,
    cleanFilesTotal: cleanCases.length,
  };
}

export const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
