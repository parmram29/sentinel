/**
 * ===========================================================================
 *  L.5  RISK - ordering findings by expected loss
 * ===========================================================================
 *
 *  THE PROBLEM
 *    Findings are currently ordered by severity word, through gravity_order.
 *    That is right as far as it goes and it cannot answer the question a
 *    reviewer actually has, which is what to fix FIRST when several things
 *    are CRITICAL.
 *
 *    Worse, it treats two claims as equal when they are not:
 *
 *      a committed AWS key, matched against a published issuer prefix
 *      a possible SQL injection, in the opinion of a language model
 *
 *    Both may be labelled CRITICAL. One is a fact; the other is a guess from
 *    a system measured at 43.8% precision, lower bound 35.3% (L.4).
 *    Sorting them together says they deserve the same attention.
 *
 *  ===========================================================================
 *  THE MODEL
 *  ===========================================================================
 *    Expected loss, the standard decision-theoretic quantity:
 *
 *        E[loss] = P(the finding is real) * loss if it is real
 *
 *    Written out:
 *
 *        risk(f) = P(real | detector) * impact(severity) * exposure(f)
 *
 *    Each factor is estimated separately because each is knowable
 *    separately, and combining them multiplicatively is what makes the
 *    result an expectation rather than a weighted opinion.
 *
 *  ---------------------------------------------------------------------------
 *  1. P(real | detector) - MEASURED, NOT ASSERTED
 *  ---------------------------------------------------------------------------
 *    This is where the evaluation harness pays for itself. Rather than
 *    inventing a confidence for each detector, the number comes from what
 *    each one was observed to do on the labelled corpus, taken as the WILSON
 *    LOWER BOUND rather than the raw rate.
 *
 *    The lower bound matters. A detector with one lucky correct answer has a
 *    raw precision of 1.0, identical to one with a hundred. The lower bound
 *    separates them - 0.21 against 0.96 - so a detector earns its ranking as
 *    evidence accumulates instead of claiming it on a single observation.
 *    This is the same construction used to rank items by rating when some
 *    have very few votes.
 *
 *    Optimism is the dangerous direction here: over-ranking a finding costs
 *    a reviewer's attention, and attention spent on noise is what gets a
 *    tool switched off.
 *
 *  ---------------------------------------------------------------------------
 *  2. impact(severity) - GEOMETRIC, NOT LINEAR
 *  ---------------------------------------------------------------------------
 *    Impact roughly quadruples per severity step:
 *
 *        INFO 1    LOW 4    MEDIUM 16    HIGH 64    CRITICAL 256
 *
 *    A linear 1..5 scale would let five MEDIUM findings outweigh one
 *    CRITICAL, which is the wrong answer: remote code execution is not five
 *    verbose error messages. Severity is a rough log scale of consequence
 *    already, so the numeric scale should be exponential to match. CVSS
 *    makes the same choice in its own way.
 *
 *    The base of 4 is a judgement, and it is the one dial in this file worth
 *    arguing about. It is stated rather than buried so that it can be.
 *
 *  ---------------------------------------------------------------------------
 *  3. exposure(f) - REACHABILITY, CRUDELY
 *  ---------------------------------------------------------------------------
 *    A vulnerability nobody can reach is worth less than the same
 *    vulnerability on a public route. Proper reachability needs a call graph
 *    and taint analysis, which this project does not have and does not claim.
 *
 *    So this is a small set of honest multipliers from evidence already in
 *    hand, each within a factor of two of 1.0. It nudges an ordering; it does
 *    not invent a reachability analysis. Anything stronger would be a
 *    confident number with nothing behind it, which is the failure mode this
 *    whole file exists to correct.
 *
 *  ===========================================================================
 *  RANKING AND BLOCKING ARE DIFFERENT DECISIONS
 *  ===========================================================================
 *    This section exists because the arithmetic contradicted a claim made in
 *    prose, and the arithmetic was right.
 *
 *    The expectation was that a 'certain' HIGH would outrank a 'probable'
 *    CRITICAL, reproducing the rule in 6.7 that only a certain finding may
 *    fail a commit status. At seven observations it did not:
 *
 *        certain HIGH        P 0.646 x impact  64  =  41.3
 *        probable CRITICAL   P 0.210 x impact 256  =  53.8
 *
 *    Impact quadruples per severity step, so certainty had to be more than
 *    4x stronger to overcome one step, and at 7/7 it was about 3x.
 *
 *    AND THAT ORDERING WAS CORRECT FOR THAT EVIDENCE. A one-in-five chance
 *    of something catastrophic deserves a reviewer's attention before a
 *    two-in-three chance of something merely serious. That is what an
 *    expectation means, and refusing it would be refusing decision theory
 *    because it disagreed with a guess.
 *
 *    THE CORPUS THEN GREW TO 100 CASES AND THE ORDER CROSSED OVER:
 *
 *        certain HIGH        P 0.904 x impact  64  =  57.9
 *        probable CRITICAL   P 0.210 x impact 256  =  53.8
 *
 *    No constant was touched. 0.904/0.210 is 4.3x, which clears the 4x a
 *    severity step costs. A detector is meant to earn its ranking as
 *    evidence accumulates, and this is what earning it looks like. Both
 *    orderings were right for the evidence available at the time, which is
 *    the property that makes the score worth computing at all.
 *
 *    THEN THE AUDIT MODEL CHANGED AND IT CROSSED BACK:
 *
 *        probable CRITICAL   P 0.250 x impact 256  =  64.1
 *        certain HIGH        P 0.904 x impact  64  =  57.8
 *
 *    Again no constant was touched. deepseek-v4-pro measured 50 of 97 where
 *    qwen-plus measured 53 of 121, so the model's lower bound rose from
 *    0.353 to 0.417 and a probable finding's 0.6 discount lands at 0.250,
 *    just past the 0.23 the old test named as the flip point.
 *
 *    THIS ONE DESERVES MORE SUSPICION THAN THE LAST, and the file should say
 *    so. The corpus growing from 25 to 100 cases was more evidence about the
 *    same detector. This is a different detector on a sample that cannot be
 *    told apart from the old one: the two precision intervals overlap. The
 *    ordering therefore moved on a difference that was not demonstrated.
 *
 *    IT IS STILL THE RIGHT CONSTANT. The alternative is to keep scoring with
 *    a reliability measured on a model that is no longer in the request
 *    path, which is not caution, just a stale number. What follows from the
 *    overlap is that this ordering is provisional and should be expected to
 *    move again, not that the ranking should be pinned to the reading that
 *    feels better.
 *
 *    THE DISTINCTION BELOW SURVIVES BOTH REVERSALS, which is the point: it
 *    was never about which one won.
 *
 *    What the contradiction actually exposed is that two different questions
 *    had been run together:
 *
 *      WHAT DO I READ FIRST?   Maximise expected loss. Being wrong costs a
 *                              few seconds of the reader's time, so a
 *                              low-probability catastrophe is worth surfacing.
 *
 *      WHAT MAY BLOCK A MERGE? An evidence threshold, NOT an expectation.
 *                              Being wrong costs somebody else their
 *                              afternoon and costs the tool its credibility.
 *                              A 21% guess must not stop a build however
 *                              large the stake, because the cost of the
 *                              error falls on a person who did not choose to
 *                              take the risk.
 *
 *    Expected loss is symmetric about who pays. Blocking is not. So blocking
 *    gets its own rule in blocksMerge() below, rather than being derived from
 *    a score that was never measuring the right thing.
 *
 *  EDIT THIS FILE WHEN
 *    - the evaluation produces new per-detector counts (DETECTOR_EVIDENCE)
 *    - a new exposure signal becomes available
 */
import { lowerBound } from "./statistics.js";
import { corroborate } from "./corroborate.js";
import type { Confidence, Detector, Finding } from "../types.js";

/**
 * What each detector was observed to do on the labelled corpus.
 *
 * THESE ARE OBSERVATIONS, NOT SETTINGS. Update them from `npm run evaluate`;
 * do not tune them to produce a preferred ordering, because the whole value
 * of the number is that it was measured rather than chosen.
 *
 * Every detector now has an entry. The model's took a paid 100-file run
 * against a provider to obtain, which is the whole reason the placeholder was
 * set below a coin flip rather than at something plausible: the only way to
 * move it was to measure it.
 */
export const DETECTOR_EVIDENCE: Record<
  Detector,
  { correct: number; reported: number }
> = {
  // 36 of 36 on the 100-case corpus in eval/. Lower bound 0.904, not 1.0.
  //
  //   Was 7 of 7, lower bound 0.646. The detector did not improve between
  //   those two lines - the evidence did, and this constant is where that
  //   shows up. A secret finding now outranks more of what it is compared
  //   against, and it earned that by being measured more times rather than
  //   by anybody raising a number.
  secret: { correct: 36, reported: 36 },
  // Verified against a mock speaking the OSV wire format, not yet against a
  // labelled corpus, so it claims the same evidence as one confirmed case.
  dependency: { correct: 1, reported: 1 },
  // NETWORK SCANNERS (3.14), AND THE HUMILITY IS THE POINT.
  //
  //   An open port is mechanically observed - a TCP handshake completed - so
  //   the instinct is to rate it as highly as the secret detector. It is not
  //   rated that way, because reliability here is measured on the same scale
  //   as everything else: against a labelled corpus, which this detector has
  //   never been run against. There is no corpus of hosts with known-correct
  //   answers, and building one is real work rather than an afternoon.
  //
  //   So it claims one confirmed case, a lower bound of 0.207, exactly like
  //   the dependency detector did before OSV was measured. A scanner finding
  //   therefore starts BELOW a measured model finding, which is the right
  //   default for something whose accuracy nobody has established.
  //
  //   RESUME(scanner-evidence) BLOCKED
  //     Needs a corpus of hosts with known open ports - a handful of
  //     containers with fixed services would do it, and would make this
  //     number real. Until then it is a placeholder that only measurement
  //     can raise.
  scanner: { correct: 1, reported: 1 },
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

/**
 * The probability assigned when a detector has no measurements.
 *
 * Deliberately below a coin flip. An unmeasured detector should not outrank
 * a measured one, and the way to change this number is to measure, not to
 * raise it.
 */
const UNMEASURED = 0.35;

/**
 * A ceiling, so nothing is ever treated as certain.
 *
 * No finite sample supports a probability of 1, and a 1 propagates through
 * the product as certainty. Even a perfectly performing detector with
 * thousands of observations tops out here.
 */
const MAX_PROBABILITY = 0.98;

export function detectorReliability(detector: Detector): number {
  const evidence = DETECTOR_EVIDENCE[detector];
  if (!evidence || evidence.reported === 0) return UNMEASURED;
  return Math.min(
    MAX_PROBABILITY,
    lowerBound(evidence.correct, evidence.reported),
  );
}

/**
 * P(real), combining what the detector claims with what it has earned.
 *
 * A 'certain' finding is mechanically verifiable - a published issuer prefix,
 * a lockfile version inside an advisory's affected range - so its
 * probability is its measured reliability directly.
 *
 * A 'probable' finding is an opinion, so it is discounted. The 0.6 factor is
 * a judgement and is stated as one; what it encodes is that a detector
 * guessing is meaningfully less reliable than the same detector matching a
 * pattern it can prove.
 */
export function probabilityReal(
  detector: Detector = "model",
  confidence: Confidence = "probable",
): number {
  const reliability = detectorReliability(detector);
  return confidence === "certain" ? reliability : reliability * 0.6;
}

/** Impact, quadrupling per severity step. See the note above on why. */
const IMPACT: Record<string, number> = {
  CRITICAL: 256,
  HIGH: 64,
  MEDIUM: 16,
  LOW: 4,
  INFO: 1,
  INFORMATIONAL: 1,
};

export function impactOf(severity: string): number {
  // An unrecognised severity is treated as INFO, never as CRITICAL. A
  // malformed response must not be able to push itself to the top of a
  // report - the same reasoning as gravityOrder in 2.5.
  return IMPACT[severity?.toUpperCase()] ?? 1;
}

export interface ExposureSignals {
  /** The change under review introduced or touched this line. */
  inChangedCode?: boolean;
  /** The file sits on a request-handling path. */
  onRequestPath?: boolean;
  /** The file is a test or a fixture. */
  isTestCode?: boolean;
  /**
   * On CISA's Known Exploited Vulnerabilities catalogue (3.11).
   *
   * Read off the finding rather than passed in by the caller, since it is a
   * property of the vulnerability and not of where it was found.
   */
  knownExploited?: boolean;

  /**
   * Another detector independently agreed with this finding (L.6, Phase 11).
   *
   * "same-input" - both read the same artifact (weaker, they can be wrong
   * together); "different-input" - one on the machine, one over the network
   * (stronger). Absent when nothing independent agreed, which is the common
   * case. Computed across a whole finding set by corroborate.ts, not read off
   * one finding, because agreement is a relationship between two.
   */
  corroboration?: import("./corroborate.js").CorroborationTier;
}

/**
 * A multiplier on impact, from evidence already in hand.
 *
 * Every factor stays within a factor of two of 1.0. This nudges an ordering;
 * it does not claim to know reachability.
 */
export function exposureOf(signals: ExposureSignals = {}): number {
  let factor = 1;

  // Somebody is looking at this right now and can fix it before it merges.
  if (signals.inChangedCode) factor *= 1.5;

  // Reachable by a request means reachable by a stranger.
  if (signals.onRequestPath) factor *= 1.5;

  // Test code is real code and can leak a real credential, so this is a
  // discount rather than a dismissal.
  if (signals.isTestCode) factor *= 0.5;

  // ACTIVELY EXPLOITED, PER CISA.
  //
  //   This is the only factor here that is not a guess about reachability.
  //   The others are heuristics from a file path; this one is a government
  //   agency stating that attacks using this vulnerability have been
  //   observed, with a remediation deadline attached for federal agencies.
  //
  //   2.0 rather than something larger, and this is the deliberate part:
  //   exposure is a MULTIPLIER ON IMPACT, and impact already quadruples per
  //   severity step. Letting exposure move a finding more than one severity
  //   step would mean the catalogue silently outranking the severity scale.
  //   Doubling lifts a KEV finding above its equals and above nothing else.
  //
  //   It also stays inside the "within a factor of two of 1.0" rule this
  //   function is documented by, rather than quietly breaking it for a
  //   signal that felt important.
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

/** Heuristics for the signals, from a path. Cheap, and honest about being rough. */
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
  /** Expected loss. Comparable across findings; the absolute value means nothing. */
  score: number;
  probability: number;
  impact: number;
  exposure: number;
  /** One sentence a person can check. */
  explanation: string;
}

/**
 * Score one finding.
 *
 * WHY THE EXPLANATION IS PART OF THE RETURN VALUE
 *   A ranking a reviewer cannot interrogate is a ranking they will not
 *   trust, and rightly. Every number here is reconstructible from the
 *   sentence, which is the property "cosine distance 0.71" does not have -
 *   the same argument made in 6.9 for choosing a deterministic retriever.
 */
export function scoreFinding(
  finding: Finding,
  signals: ExposureSignals = {},
): RiskScore {
  const detector = finding.detector ?? "model";
  const confidence = finding.confidence ?? "probable";

  const probability = probabilityReal(detector, confidence);
  const impact = impactOf(finding.severity);
  // The finding's own knownExploited wins if the caller did not say. A caller
  // that passes it explicitly - a test, or a future re-scoring path - is
  // still in charge.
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

/**
 * Order findings by expected loss, worst first.
 *
 * Ties break on severity, so the order stays stable and predictable when two
 * findings genuinely score alike.
 */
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

/**
 * The minimum probability at which this tool is willing to stop somebody's
 * merge.
 *
 * Set at the Wilson lower bound a detector reaches with a genuinely strong
 * record, which today only the mechanically verifiable detectors do. It is a
 * threshold on EVIDENCE, deliberately not on expected loss: see the note at
 * the top of this file for why the two are different decisions.
 */
export const BLOCKING_THRESHOLD = 0.6;

/**
 * May this finding fail a commit status?
 *
 * The rule 6.7 applies, now stated once and testable, rather than implied by
 * a confidence string comparison scattered through the review code.
 *
 * Note what is deliberately absent: severity. A CRITICAL the tool is only
 * 21% sure about does not block, and a MEDIUM it can prove does. The question
 * is not how bad it would be if true; it is whether the evidence justifies
 * imposing a cost on somebody else.
 */
export function blocksMerge(finding: Finding): boolean {
  const detector = finding.detector ?? "model";
  const confidence = finding.confidence ?? "probable";

  // An opinion never blocks, whatever its severity or its detector's record.
  if (confidence !== "certain") return false;

  return detectorReliability(detector) >= BLOCKING_THRESHOLD;
}
