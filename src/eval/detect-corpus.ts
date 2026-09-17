/**
 * ===========================================================================
 *  EVAL 4  DETECTION CORPUS - measuring the SIEM rules against a benchmark
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    The detection rules (server 3.26) are TESTED for firing correctly on
 *    crafted input, which is correctness, not accuracy. RESUME(detect-evidence)
 *    reserved the accuracy work: a rule has a precision and a recall like any
 *    detector, and neither had been measured against a labelled event corpus.
 *    This is that corpus and its scorer, the same shape as the host corpus
 *    (EVAL 3).
 *
 *  THE HONESTY PROBLEM, AND HOW IT IS AVOIDED
 *    A mechanical detector is easy to fake a score for: whoever writes the
 *    cases can decide the answers. So the answer key is grounded in an EXTERNAL
 *    catalogue - each expected detection cites the MITRE ATT&CK technique the
 *    rule claims (the `attack` field), the same way the host corpus cites CIS.
 *
 *    The other half of the honesty is the CLEAN cases. Firing on five failures
 *    is easy; staying silent on four, on five spread beyond the window, and on
 *    two addresses that each stay under the threshold is what separates a
 *    detector from a tripwire. Those cases carry as much weight as the hits,
 *    the same way the empty arrays do in eval/labels.json.
 *
 *  IT FEEDS THE REAL CORRELATION, NOT A PRE-JUDGED SHAPE
 *    A case stores raw material - bursts of events for a source, spaced in time
 *    - and the loader expands them into the SAME EventRow the database edge
 *    produces, then runs the SAME runDetections. So the score covers the
 *    grouping, the sliding window, and the thresholds together, not a shape
 *    somebody already decided the answer to.
 *
 *  WHAT A SMALL CORPUS MEANS FOR THE NUMBER
 *    The corpus is small, so the Wilson lower bound is modest even at 100%
 *    precision. That is the correct, honest outcome, not a disappointment - the
 *    same property the host corpus has. Grow eval/detect-corpus.json to tighten
 *    it.
 *
 *  EDIT THIS FILE WHEN
 *    - the corpus grows (add cases to eval/detect-corpus.json), or the
 *      EventRow shape or a rule's contract changes.
 */
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runDetections, type Detection, type EventRow } from "../server/03-ingest/detect.js";
import { lowerBound } from "../lib/statistics.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DETECT_CORPUS_PATH = path.resolve(HERE, "../../eval/detect-corpus.json");

/** A fixed base time; burst offsets are added to it so cases are reproducible. */
const BASE_MS = 1_700_000_000_000;

/** One expected detection, anchored to the technique the rule claims. */
export interface DetectLabel {
  rule: string;
  /** The grouped value the detection must carry (an IP, or the actor). */
  entity: string;
  /** The MITRE ATT&CK technique this answer is grounded in, e.g. "T1110". */
  attack: string;
  note?: string;
}

/** A run of like events for one source, expanded by the loader into EventRows. */
export interface Burst {
  srcIp: string | null;
  class: string;
  activity: string;
  outcome?: string | null;
  actor?: string | null;
  source?: string;
  message?: string | null;
  count: number;
  startSec: number;
  everySec: number;
}

/** A case as written in eval/detect-corpus.json - raw material, not events. */
export interface DetectCaseSpec {
  name: string;
  title: string;
  bursts: Burst[];
  expected: DetectLabel[];
}

export interface DetectCase {
  name: string;
  title: string;
  events: EventRow[];
  expected: DetectLabel[];
  /** True when the case must produce nothing: any detection is a false positive. */
  clean: boolean;
}

/** Expand one case's bursts into the EventRows runDetections consumes. */
export function eventsFromSpec(spec: DetectCaseSpec): EventRow[] {
  const events: EventRow[] = [];
  let seq = 0;
  for (const b of spec.bursts) {
    for (let i = 0; i < b.count; i++) {
      const at = BASE_MS + (b.startSec + i * b.everySec) * 1000;
      events.push({
        ref: `${spec.name}-${seq++}`,
        occurredAt: new Date(at).toISOString(),
        class: b.class,
        activity: b.activity,
        actor: b.actor ?? null,
        srcIp: b.srcIp,
        sourceName: b.source ?? "host-01",
        outcome: b.outcome ?? null,
        message: b.message ?? `${b.activity} for ${b.actor ?? "unknown"}`,
      });
    }
  }
  return events;
}

export async function loadDetectCorpus(): Promise<DetectCase[]> {
  const raw = JSON.parse(await readFile(DETECT_CORPUS_PATH, "utf8"));
  const specs: DetectCaseSpec[] = raw.cases;
  const seen = new Set<string>();
  for (const s of specs) {
    if (seen.has(s.name)) throw new Error(`Duplicate detect case name: ${s.name}`);
    seen.add(s.name);
  }
  return specs.map((spec) => ({
    name: spec.name,
    title: spec.title,
    events: eventsFromSpec(spec),
    expected: spec.expected,
    clean: spec.expected.length === 0,
  }));
}

export interface DetectJudgement {
  name: string;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  missed: DetectLabel[];
  spurious: Detection[];
}

/**
 * Score one case. A label is matched by an unclaimed detection of the same rule
 * carrying the same entity. One label, one match - a rule that fires twice for
 * one expected detection is one true positive and one false positive, the same
 * rule metrics.ts uses for the source corpus.
 */
export function judgeDetections(detections: Detection[], expected: DetectLabel[]): DetectJudgement {
  const claimed = new Set<number>();
  const missed: DetectLabel[] = [];

  for (const label of expected) {
    const idx = detections.findIndex(
      (d, i) => !claimed.has(i) && d.rule === label.rule && d.entity === label.entity,
    );
    if (idx >= 0) claimed.add(idx);
    else missed.push(label);
  }

  const spurious = detections.filter((_, i) => !claimed.has(i));
  return {
    name: "",
    truePositives: claimed.size,
    falsePositives: spurious.length,
    falseNegatives: missed.length,
    missed,
    spurious,
  };
}

export interface DetectCorpusResult {
  cases: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  /** Wilson lower bound of precision - the honest floor for the rule set. */
  reliabilityLowerBound: number;
  evidence: { correct: number; reported: number };
  judgements: DetectJudgement[];
}

/** Run the whole detection corpus through the real rules and score it. */
export async function runDetectCorpus(): Promise<DetectCorpusResult> {
  const corpus = await loadDetectCorpus();
  const judgements = corpus.map((c) => ({
    ...judgeDetections(runDetections(c.events), c.expected),
    name: c.name,
  }));

  const tp = judgements.reduce((n, j) => n + j.truePositives, 0);
  const fp = judgements.reduce((n, j) => n + j.falsePositives, 0);
  const fn = judgements.reduce((n, j) => n + j.falseNegatives, 0);
  const reported = tp + fp;

  return {
    cases: corpus.length,
    truePositives: tp,
    falsePositives: fp,
    falseNegatives: fn,
    precision: reported === 0 ? 0 : tp / reported,
    recall: tp + fn === 0 ? 0 : tp / (tp + fn),
    reliabilityLowerBound: reported === 0 ? 0 : lowerBound(tp, reported),
    evidence: { correct: tp, reported },
    judgements,
  };
}
