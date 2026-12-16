/**
 * ===========================================================================
 *  EVAL 6  SCANNER CORPUS - measuring the network scanner against a benchmark
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    The scanner detector (3.14) entered the ranking at the unmeasured
 *    placeholder (Wilson lower bound 0.207, DETECTOR_EVIDENCE.scanner in
 *    risk.ts), exactly like a detector nobody has scored - "no corpus of
 *    hosts with known-correct answers... building one is real work rather
 *    than an afternoon." RESUME(scanner-evidence) reserved that work; this
 *    is it.
 *
 *  THE HONESTY PROBLEM, AND HOW IT IS AVOIDED
 *    Same shape as the host corpus (EVAL 3): if the same person writes the
 *    cases and decides the answers, the score is whatever they want it to
 *    be. Here the answer key is simpler to keep honest than either EVAL 3
 *    or 4 - it does not even need an external catalogue, because the
 *    ground truth is a fact about the world: a specific Docker container
 *    running a specific, named service was deliberately started before the
 *    scan ran. The label is "what did I actually start", not an opinion
 *    about what nmap's output means.
 *
 *  REAL CAPTURES, NOT SYNTHETIC XML
 *    Unlike the host corpus's synthetic sshd_config/socket text (honestly
 *    documented there as a real limitation - "a fixture cannot own a real
 *    /etc/shadow"), every case here is a real nmap -sT -sV capture against
 *    a real container (Redis, PostgreSQL, memcached, Apache), scanned on a
 *    real Kali host. The clean case is a real closed port, not an invented
 *    one. This is the stronger kind of evidence scan-fixtures/README.md
 *    already distinguishes from a synthetic structural fixture - except
 *    aimed at measuring ACCURACY, not just proving the parser reads the
 *    format.
 *
 *  IT FEEDS THE REAL PIPELINE, NOT A PRE-JUDGED SHAPE
 *    A case stores the raw captured XML. The loader runs it through the
 *    SAME parseNmapXml the live scan route uses, and the scorer runs the
 *    SAME findingsFromPorts - so the score covers the XML parsing and the
 *    port-to-severity classification together.
 *
 *  WHAT A SMALL CORPUS MEANS FOR THE NUMBER
 *    Five cases is a start, not a destination - the Wilson lower bound
 *    will be modest even at 100% precision, which is the honest outcome,
 *    not a disappointment, the same property the host and detection
 *    corpora already have. Grow eval/scanner-corpus.json (more services,
 *    more clean cases - a filtered port, a non-sensitive port like 443)
 *    to tighten it.
 *
 *  EDIT THIS FILE WHEN
 *    - the corpus grows (add cases to eval/scanner-corpus.json - a real
 *      nmap -sT -sV -oX capture against a container running a known
 *      service, same as the existing cases), or the OpenPort/Finding
 *      shape changes.
 */
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseNmapXml, findingsFromPorts, type OpenPort } from "../server/03-detect/scan-parse.js";
import { lowerBound } from "../lib/statistics.js";
import type { Finding } from "../types.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const SCANNER_CORPUS_PATH = path.resolve(HERE, "../../eval/scanner-corpus.json");

export interface ScannerLabel {
  cwe: string;
  port: string;
  note: string;
}

export interface ScannerCaseSpec {
  name: string;
  title: string;
  target: string;
  xml: string;
  expected: ScannerLabel[];
}

export interface ScannerCase {
  name: string;
  title: string;
  target: string;
  ports: OpenPort[];
  expected: ScannerLabel[];

  clean: boolean;
}

export async function loadScannerCorpus(): Promise<ScannerCase[]> {
  const raw = JSON.parse(await readFile(SCANNER_CORPUS_PATH, "utf8"));
  const specs: ScannerCaseSpec[] = raw.cases;
  const seen = new Set<string>();
  for (const s of specs) {
    if (seen.has(s.name)) throw new Error(`Duplicate scanner case name: ${s.name}`);
    seen.add(s.name);
  }
  return specs.map((spec) => ({
    name: spec.name,
    title: spec.title,
    target: spec.target,
    ports: parseNmapXml(spec.xml),
    expected: spec.expected,
    clean: spec.expected.length === 0,
  }));
}

export interface ScannerJudgement {
  name: string;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  missed: ScannerLabel[];
  spurious: Finding[];
}

export function judgeScanner(
  target: string,
  findings: Finding[],
  expected: ScannerLabel[],
): ScannerJudgement {
  const claimed = new Set<number>();
  const missed: ScannerLabel[] = [];

  for (const label of expected) {
    const affectedCode = `${target}:${label.port}`;
    const idx = findings.findIndex(
      (f, i) => !claimed.has(i) && f.cwe === label.cwe && f.affectedCode === affectedCode,
    );
    if (idx >= 0) claimed.add(idx);
    else missed.push(label);
  }

  const spurious = findings.filter((_, i) => !claimed.has(i));
  return {
    name: "",
    truePositives: claimed.size,
    falsePositives: spurious.length,
    falseNegatives: missed.length,
    missed,
    spurious,
  };
}

export interface ScannerCorpusResult {
  cases: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;

  reliabilityLowerBound: number;
  evidence: { correct: number; reported: number };
  judgements: Array<ScannerJudgement & { name: string }>;
}

export async function runScannerCorpus(): Promise<ScannerCorpusResult> {
  const corpus = await loadScannerCorpus();
  const judgements = corpus.map((c) => {
    const findings = findingsFromPorts(c.target, c.ports);
    return { ...judgeScanner(c.target, findings, c.expected), name: c.name };
  });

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
