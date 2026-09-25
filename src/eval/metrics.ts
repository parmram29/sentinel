
import type { Finding } from "../types.js";
import type { Case, Label } from "./corpus.js";

export const LINE_TOLERANCE = 3;

export interface Judgement {
  caseName: string;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  
  missed: Label[];
  spurious: Finding[];
  
  matched: Finding[];
}

export interface Metrics {
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  f1: number;
  
  cleanFilesQuiet: number;
  cleanFilesTotal: number;
}

function cwesMatch(a: string | undefined, b: string): boolean {
  if (!a) return false;
  return a.trim().toUpperCase() === b.trim().toUpperCase();
}

function linesMatch(finding: Finding, label: Label): boolean {
  
  
  
  if (finding.lineStart == null) return true;
  return Math.abs(finding.lineStart - label.line) <= LINE_TOLERANCE;
}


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


export function summarise(
  judgements: Judgement[],
  cases: Case[],
): Metrics {
  const tp = judgements.reduce((n, j) => n + j.truePositives, 0);
  const fp = judgements.reduce((n, j) => n + j.falsePositives, 0);
  const fn = judgements.reduce((n, j) => n + j.falseNegatives, 0);

  
  
  
  
  
  
  const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 =
    precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);

  
  
  
  
  
  
  
  
  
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
