
import { lowerBound } from "./statistics.js";
import { corroborate } from "./corroborate.js";
import type { Confidence, Detector, Finding } from "../types.js";


export const DETECTOR_EVIDENCE: Record<
  Detector,
  { correct: number; reported: number }
> = {
  
  
  
  
  
  
  
  secret: { correct: 36, reported: 36 },
  
  
  dependency: { correct: 1, reported: 1 },
  // NETWORK SCANNERS (3.14), NOW MEASURED.
  //
  //   An open port is mechanically observed - a TCP handshake completed - but
  //   "mechanical" is not "reliable" until it is measured, and the
  //   placeholder here (1 of 1, lower bound 0.207) said exactly that, the
  //   same way the dependency detector's did before OSV was measured and the
  //   host detector's did before the CIS-anchored corpus.
  //
  //   MEASURED: 4 of 4 on a 5-case corpus (eval/scanner-corpus.json), Wilson
  //   lower bound 0.510. Unlike the host corpus's synthetic fixtures, every
  //   case here is a REAL nmap -sT -sV capture against a real Docker
  //   container running a real, fixed service (Redis, PostgreSQL, memcached,
  //   Apache) - the ground truth is simply which service was deliberately
  //   started before the scan ran. The clean case is a real closed port,
  //   not an invented one.
  //
  //   RESUME(scanner-evidence) KNOWN
  //     Five cases, one of them clean, is a start - grow
  //     eval/scanner-corpus.json (more services, more clean cases: a
  //     filtered port, a non-sensitive port like 443) to raise the bound.
  //     Do not hand-edit the counts below - a test pins them to the corpus.
  scanner: { correct: 4, reported: 4 },
  // THE HOST DETECTOR (3.17), NOW MEASURED.
  //
  //   Its observations are the most mechanical in the product - a file mode, a
  //   row in the kernel's listen table, a line in sshd_config - but "mechanical"
  //   is not "reliable" until it is measured, and the placeholder here (1 of 1,
  //   lower bound 0.207) said exactly that. It is measured now.
  //
  //   MEASURED: 17 of 17 on the 16-case host corpus (eval/host-corpus.json),
  //   Wilson lower bound 0.816. The corpus answer key is anchored to the CIS
  //   Benchmark for Linux, not to this project's opinion, and half its cases
  //   are CLEAN (a per-user Match block, loopback-only services, SSH on 22, the
  //   standard 0640 /etc/shadow) so the number reflects staying quiet as much
  //   as flagging. It is a synthetic corpus, so the bound is honest-but-modest
  //   and rises when the corpus grows or real captured hosts are added.
  //
  //   THE CORPUS ALREADY PAID FOR ITSELF: it caught a false positive on the
  //   CIS-compliant 0640 /etc/shadow mode, which 3.17 was fixed to stop
  //   flagging. That is the eval loop working - measure, find the flaw, fix it.
  //
  //   RESUME(host-evidence) KNOWN
  //     The corpus is synthetic (CIS-anchored HostFacts, not live machines) and
  //     small, so the lower bound is conservative. Grow it, or add real
  //     captured HostFacts from an audited machine, and re-run `npm run
  //     evaluate` to raise it. Do not hand-edit the counts - a test pins them
  //     to the corpus.
  host: { correct: 17, reported: 17 },
  //
  //
  //  RESUME(model-evidence) KNOWN
  //    Measured, and the measurement is one sample of one model. Re-measure
  //    after any change to the prompt, the rule pack or the model, with
  //    `npm run evaluate -- --model`, and replace both numbers below. Do not
  //    nudge them by hand - the value of the figure is that it was observed.
  //
  //    Changing it moves the ranking, and this replacement moved it. See the
  //    crossover note in the file header and the test that pins it.
  //
  // MEASURED: 50 of 97 on the 100-case corpus, deepseek-v4-pro with the rule
  // pack on. Precision 0.515, 95% CI 0.417 to 0.612. Wilson lower bound
  // 0.417. Recall 50 of 53, 0.943, 95% CI 0.846 to 0.981.
  //
  //   WHY THIS IS DEEPSEEK AND NOT QWEN. The constant has to describe the
  //   detector that is actually running, and AUDIT_MODEL is deepseek-v4-pro.
  //   A reliability measured on a model no longer in the path is not a
  //   pessimistic estimate, it is a wrong one.
  //
  //   THE PREVIOUS MEASUREMENT, AND WHY IT IS NOT A "BEFORE" IN AN
  //   IMPROVEMENT STORY:
  //
  //       qwen-plus        43.8%   95% CI [35.3, 52.7]   n=121
  //       deepseek-v4-pro  51.5%   95% CI [41.7, 61.2]   n=97
  //
  //   THE INTERVALS OVERLAP, and each contains the other's point estimate.
  //   The samples cannot distinguish the two models. DeepSeek scored higher;
  //   that is all this supports. Anything stronger would be reading a
  //   7.7-point gap as a result when the arithmetic says it is noise.
  //
  //   n IS 97 AND NOT 121 BECAUSE THE SAMPLE IS SMALLER, NOT BECAUSE THE
  //   MODEL REPORTED LESS. deepseek-v4-pro refuses forced tool calls, so it
  //   runs in JSON mode (6.5), which is a weaker guarantee than a schema the
  //   provider enforces. 5 of 100 files came back unparseable and are
  //   excluded from the denominator. qwen-plus, with the forced schema, had
  //   no shape failures. That is the cost of the switch, and it is paid for
  //   a precision gain that cannot be demonstrated.
  //
  //   The shape of the result is unchanged and matters more than the figure.
  //   Recall is 0.943 and precision is 0.515: the model finds nearly
  //   everything and is wrong about as often as it is right when it speaks.
  //   That is precisely the over-reporting the rule pack exists to correct,
  //   and precisely why blocksMerge() refuses to let a model finding fail a
  //   build.
  model: { correct: 50, reported: 97 },
};


const UNMEASURED = 0.35;


const MAX_PROBABILITY = 0.98;

export function detectorReliability(detector: Detector): number {
  const evidence = DETECTOR_EVIDENCE[detector];
  if (!evidence || evidence.reported === 0) return UNMEASURED;
  return Math.min(
    MAX_PROBABILITY,
    lowerBound(evidence.correct, evidence.reported),
  );
}


export function probabilityReal(
  detector: Detector = "model",
  confidence: Confidence = "probable",
): number {
  const reliability = detectorReliability(detector);
  return confidence === "certain" ? reliability : reliability * 0.6;
}


const IMPACT: Record<string, number> = {
  CRITICAL: 256,
  HIGH: 64,
  MEDIUM: 16,
  LOW: 4,
  INFO: 1,
  INFORMATIONAL: 1,
};

export function impactOf(severity: string): number {
  
  
  
  return IMPACT[severity?.toUpperCase()] ?? 1;
}

export interface ExposureSignals {
  
  inChangedCode?: boolean;
  
  onRequestPath?: boolean;
  
  isTestCode?: boolean;
  
  knownExploited?: boolean;

  
  corroboration?: import("./corroborate.js").CorroborationTier;
}


export function exposureOf(signals: ExposureSignals = {}): number {
  let factor = 1;

  
  if (signals.inChangedCode) factor *= 1.5;

  
  if (signals.onRequestPath) factor *= 1.5;

  
  
  if (signals.isTestCode) factor *= 0.5;

  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  if (signals.knownExploited) factor *= 2;

  // CORROBORATION (L.6, Phase 11, docs/CORROBORATION.md).
  //
  //   A second detector agreeing on the same fact is evidence, and it is
  //   folded in here rather than into P(real) on purpose: it is a bounded
  //   nudge on impact, not an inference about the detector's accuracy, exactly
  //   as KEV above is. Both multipliers stay within the "factor of two of 1.0"
  //   rule this function is documented by, and both stay BELOW the KEV 2.0 -
  //   which is correct, because "a government agency observed this being
  //   exploited" is stronger evidence than "two of my own detectors agree".
  //
  //   different-input (host config plus an off-machine scan) is rated above
  //   same-input (two readers of the same file) because only the first pair is
  //   genuinely independent - see docs/CORROBORATION.md sec 5.
  //
  //   NOT YET WIRED INTO THE DEFAULT RANKING. The pipeline still calls plain
  //   byRisk; this fires only through byRiskCorroborated, which nothing ships
  //   through until the corpus shows corroborated findings are more often
  //   real. RESUME(corroboration-measured).
  if (signals.corroboration === "different-input") factor *= 1.5;
  else if (signals.corroboration === "same-input") factor *= 1.25;

  return factor;
}


export function signalsFor(
  sourceLabel: string | null | undefined,
  inChangedCode = false,
): ExposureSignals {
  const path = (sourceLabel ?? "").toLowerCase();
  return {
    inChangedCode,
    onRequestPath:
      /(^|\/)(routes?|handlers?|controllers?|api|views?|endpoints?)(\/|\.)/.test(path),
    isTestCode:
      /(^|\/)(tests?|__tests__|spec|fixtures?|mocks?)(\/|\.)/.test(path) ||
      /\.(test|spec)\./.test(path),
  };
}

export interface RiskScore {
  
  score: number;
  probability: number;
  impact: number;
  exposure: number;
  
  explanation: string;
}


export function scoreFinding(
  finding: Finding,
  signals: ExposureSignals = {},
): RiskScore {
  const detector = finding.detector ?? "model";
  const confidence = finding.confidence ?? "probable";

  const probability = probabilityReal(detector, confidence);
  const impact = impactOf(finding.severity);
  
  
  
  const exposure = exposureOf({
    knownExploited: finding.knownExploited,
    ...signals,
  });

  const evidence = DETECTOR_EVIDENCE[detector];
  const measured =
    evidence && evidence.reported > 0
      ? `${evidence.correct}/${evidence.reported} correct on the corpus`
      : "not yet measured";

  return {
    score: probability * impact * exposure,
    probability,
    impact,
    exposure,
    explanation:
      `${finding.severity} (impact ${impact}) from the ${detector} detector, ` +
      `${confidence}, ${measured}, so P(real) is about ${probability.toFixed(2)}` +
      (exposure !== 1 ? `, exposure x${exposure.toFixed(2)}` : "") +
      (finding.knownExploited ? `, and CISA lists it as actively exploited` : "") +
      `.`,
  };
}


export function byRisk<T extends Finding>(
  findings: T[],
  signalsFor: (f: T) => ExposureSignals = () => ({}),
): T[] {
  return [...findings].sort((a, b) => {
    const diff = scoreFinding(b, signalsFor(b)).score - scoreFinding(a, signalsFor(a)).score;
    if (Math.abs(diff) > 1e-9) return diff;
    return impactOf(b.severity) - impactOf(a.severity);
  });
}

/**
 * Like byRisk, but first cross-checks the whole set for corroboration (L.6)
 * and folds each finding's tier into its exposure signals, so a finding two
 * detectors independently agree on ranks above an identical one that stands
 * alone.
 *
 * MEASURED, AND CORRECTLY NOT SHIPPED
 *   The question docs/CORROBORATION.md sec 6 step 2 poses - are corroborated
 *   findings more often real than uncorroborated ones? - has now been measured.
 *   `npm run evaluate -- --model` on the 100-case corpus reported ZERO
 *   corroborated findings (same-input 0/0, different-input 0/0), so no tier is
 *   justified and this function stays unused: byRisk is the default, and the
 *   multipliers in exposureOf are a documented no-op.
 *
 *   The zero is structural, not a shortfall. The source corpus runs only the
 *   secret and model detectors; there is no host audit or scan on a source file
 *   for the different-input tier, and audit.ts dedupes a model finding that
 *   lands on a scanner's credential before corroboration could pair them. So
 *   this corpus cannot exercise corroboration by construction.
 *
 *   RESUME(corroboration-corpus) KNOWN
 *     The only thing that could justify the multiplier is a purpose-built
 *     multi-detector corpus - a host with ports a scan also sees, a dependency
 *     in both a lockfile and the installed set, labelled real/not-real - where
 *     corroboration can actually occur. Build that and re-run the lift measure
 *     (src/eval/corroboration-lift.ts) before wiring byRiskCorroborated in.
 *     Until then the mechanism stays built, tested, and unused.
 */
export function byRiskCorroborated<T extends Finding>(
  findings: T[],
  signalsFor: (f: T) => ExposureSignals = () => ({}),
): T[] {
  const marks = corroborate(findings);
  const tierOf = new Map<T, ExposureSignals["corroboration"]>();
  findings.forEach((f, i) => tierOf.set(f, marks[i]?.tier));

  return byRisk(findings, (f) => {
    const tier = tierOf.get(f);
    return tier ? { ...signalsFor(f), corroboration: tier } : signalsFor(f);
  });
}


export const BLOCKING_THRESHOLD = 0.6;


export function blocksMerge(finding: Finding): boolean {
  const detector = finding.detector ?? "model";
  const confidence = finding.confidence ?? "probable";

  
  if (confidence !== "certain") return false;

  return detectorReliability(detector) >= BLOCKING_THRESHOLD;
}
