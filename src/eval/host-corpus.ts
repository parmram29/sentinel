/**
 * ===========================================================================
 *  EVAL 3  HOST CORPUS - measuring the host detector against a benchmark
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    The host detector (3.17, 3.19) enters the ranking at the unmeasured
 *    placeholder (Wilson lower bound 0.207), exactly like a detector nobody
 *    has scored. This is the corpus that scores it, so DETECTOR_EVIDENCE.host
 *    can hold a measured number instead of a guess. RESUME(host-evidence)
 *    reserved this work; this is it.
 *
 *  THE HONESTY PROBLEM, AND HOW IT IS AVOIDED
 *    A mechanical detector is easy to fake a score for: if the same person
 *    writes both the test cases AND the "correct" answers, precision is
 *    whatever they decide it is. So the answer key here is NOT an opinion - it
 *    cites the CIS Benchmark for Linux (the `cis` field on every label). Each
 *    expected finding points at a numbered, published hardening rule, and each
 *    clean case is clean because no CIS rule is violated. The grader is an
 *    external standard, not this file's author.
 *
 *    The other half of the honesty is the CLEAN cases. Flagging root login is
 *    easy; staying quiet about a per-user Match block, a loopback-only
 *    service, or SSH simply answering on port 22 is what separates a detector
 *    from a tripwire. Those cases are the more valuable half, the same way the
 *    empty arrays are in eval/labels.json.
 *
 *  IT FEEDS REAL FACTS, NOT PRE-JUDGED ONES
 *    A case stores raw material - the text of sshd_config, the lines `ss`
 *    prints, octal file modes - and the loader builds a HostFacts the way the
 *    machine would, running the SAME parseSockets the live probe uses. So the
 *    score covers the socket parsing and the posture judgement together, not
 *    just a shape somebody already decided the answer to.
 *
 *  WHAT IT DOES NOT COVER, STATED PLAINLY
 *    statMode's actual filesystem read is not exercised (a fixture cannot own
 *    a real /etc/shadow), so file MODES are supplied and the group/other bit
 *    is computed here by the same rule facts.ts uses. And the corpus is
 *    small, so the Wilson lower bound will be modest even at 100% precision -
 *    which is the correct, honest outcome, not a disappointment.
 *
 *  EDIT THIS FILE WHEN
 *    - the host corpus grows (add cases to eval/host-corpus.json), or the
 *      HostFacts shape changes.
 */
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseSockets, type FileMode, type HostFacts, type ProbeResult } from "../server/03-detect/host/facts.js";
import { assessHost } from "../server/03-detect/host/posture.js";
import { lowerBound } from "../lib/statistics.js";
import type { Finding } from "../types.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const HOST_CORPUS_PATH = path.resolve(HERE, "../../eval/host-corpus.json");

/** One expected finding, anchored to a published benchmark rule. */
export interface HostLabel {
  cwe: string;
  /** A substring that must appear in the finding's affectedCode to match it. */
  match: string;
  /** The external rule this answer is grounded in, e.g. "CIS 5.2.7". */
  cis?: string;
  note: string;
}

/** A case as written in eval/host-corpus.json - raw material, not a HostFacts. */
export interface HostCaseSpec {
  name: string;
  title: string;
  sshdConfig?: string | null;
  passwd?: string | null;
  /** Raw `ss -tulpn` output; parsed by the real parseSockets. */
  sockets?: string | null;
  firewall?: string | null;
  fileModes?: Array<{ path: string; mode: string }>;
  container?: boolean;
  expected: HostLabel[];
}

export interface HostCase {
  name: string;
  title: string;
  facts: HostFacts;
  expected: HostLabel[];
  /** True when the case must produce nothing: any finding is a false positive. */
  clean: boolean;
}

function ok<T>(value: T): ProbeResult<T> {
  return { status: "ok", value };
}
const ABSENT: ProbeResult<never> = { status: "absent", note: "not part of this case" };

/** The same rule facts.ts (statMode) uses: any group or other bit set. */
function groupOrOtherReadable(octal: string): boolean {
  return (parseInt(octal, 8) & 0o077) !== 0;
}

/** Turn a written-down case into the HostFacts the detector consumes. */
export function factsFromSpec(spec: HostCaseSpec): HostFacts {
  const fileModes: FileMode[] = (spec.fileModes ?? []).map((f) => ({
    path: f.path,
    mode: f.mode,
    groupOrOtherReadable: groupOrOtherReadable(f.mode),
    // posture.ts does not read ownedByThisUser, so a fixed value is honest.
    ownedByThisUser: true,
  }));

  return {
    identity: {
      id: "debian",
      versionId: "12",
      prettyName: "Debian GNU/Linux 12",
      kernel: "6.1.0",
      arch: "x64",
      container: spec.container ?? false,
    },
    sshdConfig: spec.sshdConfig ? ok(spec.sshdConfig) : ABSENT,
    passwd: spec.passwd ? ok(spec.passwd) : ABSENT,
    sockets: spec.sockets != null ? ok(parseSockets(spec.sockets)) : ABSENT,
    firewall: spec.firewall ? ok(spec.firewall) : ABSENT,
    packages: ABSENT,
    pip: ABSENT,
    npmGlobal: ABSENT,
    fileModes,
    unreadableFiles: [],
  };
}

export async function loadHostCorpus(): Promise<HostCase[]> {
  const raw = JSON.parse(await readFile(HOST_CORPUS_PATH, "utf8"));
  const specs: HostCaseSpec[] = raw.cases;
  const seen = new Set<string>();
  for (const s of specs) {
    if (seen.has(s.name)) throw new Error(`Duplicate host case name: ${s.name}`);
    seen.add(s.name);
  }
  return specs.map((spec) => ({
    name: spec.name,
    title: spec.title,
    facts: factsFromSpec(spec),
    expected: spec.expected,
    clean: spec.expected.length === 0,
  }));
}

export interface HostJudgement {
  name: string;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  missed: HostLabel[];
  spurious: Finding[];
}

/**
 * Score one case. A label is matched by an unclaimed finding of the same CWE
 * whose affectedCode contains the label's `match` string. One label, one
 * match - reporting the same problem twice is one true positive and one false
 * positive, the same rule metrics.ts uses for the source corpus.
 */
export function judgeHost(findings: Finding[], expected: HostLabel[]): HostJudgement & { name: string } {
  const claimed = new Set<number>();
  const missed: HostLabel[] = [];

  for (const label of expected) {
    const idx = findings.findIndex(
      (f, i) =>
        !claimed.has(i) &&
        f.cwe === label.cwe &&
        (f.affectedCode ?? "").toLowerCase().includes(label.match.toLowerCase()),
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

export interface HostCorpusResult {
  cases: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
  /** Wilson lower bound of precision - the number DETECTOR_EVIDENCE.host holds. */
  reliabilityLowerBound: number;
  /** {correct, reported} to paste into DETECTOR_EVIDENCE.host. */
  evidence: { correct: number; reported: number };
  judgements: Array<HostJudgement & { name: string }>;
}

/** Run the whole host corpus through the real detector and score it. */
export async function runHostCorpus(): Promise<HostCorpusResult> {
  const corpus = await loadHostCorpus();
  const judgements = corpus.map((c) => {
    const findings = assessHost(c.facts).findings;
    return { ...judgeHost(findings, c.expected), name: c.name };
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
