/**
 * ===========================================================================
 *  L.7  FEATURES - turning a finding into numbers a model can learn from
 * ===========================================================================
 *
 *  WHAT THIS IS FOR
 *    Today every model finding is assigned the SAME probability of being
 *    real: 0.353, the Wilson lower bound of what the model scored across the
 *    whole corpus (L.5). That is honest and it is very blunt. It says a
 *    reported SQL injection in a Python web handler and a reported
 *    vulnerability in a README are equally likely to be true, which nobody
 *    believes.
 *
 *    The measured run says so plainly. Of 121 model findings, 53 were real
 *    and 68 were not, and the false ones were not spread evenly - they
 *    clustered on documentation and test files: SETUP.md, quickstart.md,
 *    build.bat, checkout-test.js, stripe-test.js, jwt-decode-util.ts.
 *
 *    THAT CLUSTERING IS A PATTERN, AND A PATTERN IS SOMETHING A MODEL CAN
 *    LEARN. This module turns a finding into the features that pattern would
 *    have to be expressed in.
 *
 *  ===========================================================================
 *  WHY THE FEATURES LIVE HERE AND NOT IN THE TRAINING SCRIPT
 *  ===========================================================================
 *    Training happens in Python, because XGBoost and SHAP are Python. Scoring
 *    happens here, in the request path, because the deployed application must
 *    not need a Python runtime.
 *
 *    That split has one classic failure mode, and it is severe:
 *    TRAINING/SERVING SKEW. If the training script computes "is this a test
 *    file" one way and the server computes it another, the model is served
 *    inputs it never saw, and the damage is silent - no error, just quietly
 *    wrong probabilities.
 *
 *    So the features are defined ONCE, here, and the training data is
 *    EXPORTED from this function rather than recomputed in Python. The Python
 *    side never parses a finding; it reads the numbers this produced.
 *
 *  ===========================================================================
 *  WHY THESE FEATURES AND NOT AN EMBEDDING
 *  ===========================================================================
 *    An embedding of the finding text would very likely predict better. It
 *    would also be unexplainable, and this project has already refused that
 *    trade once, in 6.9, when it chose a deterministic rule filter over
 *    vector retrieval.
 *
 *    The same argument applies with more force here, because this score
 *    decides what a reviewer reads first. "Cosine distance 0.71" is not an
 *    answer to "why is this at the top". A named feature with a SHAP value
 *    is: "reported in a file whose name contains 'test', which historically
 *    made a finding 3x less likely to be real".
 *
 *    Every feature below is one a person can check by looking at the file.
 *
 *  EDIT THIS FILE WHEN
 *    - a new signal becomes available (add it, then RETRAIN - an unused
 *      feature is harmless, a feature the model never saw is not)
 *    - never, to make a particular finding rank higher. That is what the
 *      training data is for.
 */
import type { Finding } from "../types.js";

/**
 * The feature vector, named.
 *
 * Order matters and is fixed by FEATURE_NAMES below, because the model is a
 * plain array of numbers on the Python side and a mismatch would silently
 * feed the wrong value to the wrong split.
 */
export interface Features {
  /** Severity as its geometric impact weight (L.5), logged to keep it tame. */
  severityWeight: number;
  /** 1 when the detector proved it mechanically, 0 when it is an opinion. */
  isCertain: number;
  /** 1 when a deterministic detector produced it. */
  isDeterministic: number;

  /** 1 when the finding carries a CWE at all. A vague finding often has none. */
  hasCwe: number;
  /** 1 when it points at specific lines rather than the file in general. */
  hasLineNumbers: number;
  /** 1 when it quotes the offending code. */
  hasAffectedCode: number;

  /** Characters of quoted code, logged. Long quotes tend to be vaguer. */
  affectedCodeLength: number;
  /** Characters of the finding text, logged. */
  summaryLength: number;

  // --- what KIND of file it is -------------------------------------------
  // The strongest observed signal in the measured run. The model reports
  // vulnerabilities in prose and in test fixtures, and those are the reports
  // most often wrong.
  /** Documentation: .md, .txt, .rst. */
  inDocumentation: number;
  /** Test or fixture code. */
  inTestCode: number;
  /** Configuration and build description rather than executable logic. */
  inConfig: number;
  /** Vendored, generated or minified. */
  inVendored: number;
  /** Paths where security decisions genuinely concentrate. */
  inSecurityPath: number;

  // --- what the finding is ABOUT -----------------------------------------
  /** 1 when the CWE is in the injection family, which the model over-reports. */
  isInjectionFamily: number;
  /** 1 when it concerns a credential. */
  isCredential: number;
  /** 1 when it concerns cryptography. */
  isCrypto: number;

  /**
   * How many findings the model reported in this same file.
   *
   * A model that finds one thing in a file is making a claim. A model that
   * finds seven is often pattern-matching on the topic of the file rather
   * than on its behaviour, and the measured run showed exactly that on
   * SETUP.md and legacy-config.php, which drew four each.
   */
  findingsInSameFile: number;
}

/** Fixed order. The Python side indexes by position. */
export const FEATURE_NAMES: Array<keyof Features> = [
  "severityWeight",
  "isCertain",
  "isDeterministic",
  "hasCwe",
  "hasLineNumbers",
  "hasAffectedCode",
  "affectedCodeLength",
  "summaryLength",
  "inDocumentation",
  "inTestCode",
  "inConfig",
  "inVendored",
  "inSecurityPath",
  "isInjectionFamily",
  "isCredential",
  "isCrypto",
  "findingsInSameFile",
];

const SEVERITY_WEIGHT: Record<string, number> = {
  CRITICAL: 256,
  HIGH: 64,
  MEDIUM: 16,
  LOW: 4,
  INFO: 1,
  INFORMATIONAL: 1,
};

/** CWEs the model reaches for most readily, from the measured run. */
const INJECTION_CWE = new Set(["CWE-89", "CWE-78", "CWE-79", "CWE-95", "CWE-943", "CWE-90"]);
const CREDENTIAL_CWE = new Set(["CWE-798", "CWE-259", "CWE-321", "CWE-522"]);
const CRYPTO_CWE = new Set(["CWE-327", "CWE-328", "CWE-330", "CWE-338", "CWE-916"]);

/** log1p, so a 40,000 character quote does not dwarf every other feature. */
const soft = (n: number) => Math.log1p(Math.max(0, n));

export interface FeatureContext {
  /** The file the finding was reported in, if known. */
  sourceLabel?: string;
  /** Total findings reported in that same file by the same run. */
  findingsInSameFile?: number;
}

export function extractFeatures(
  finding: Finding,
  context: FeatureContext = {},
): Features {
  const path = (context.sourceLabel ?? "").toLowerCase();
  const cwe = finding.cwe ?? "";
  const severity = (finding.severity ?? "").toUpperCase();

  return {
    severityWeight: soft(SEVERITY_WEIGHT[severity] ?? 1),
    isCertain: finding.confidence === "certain" ? 1 : 0,
    isDeterministic: finding.detector && finding.detector !== "model" ? 1 : 0,

    hasCwe: cwe ? 1 : 0,
    hasLineNumbers: finding.lineStart != null ? 1 : 0,
    hasAffectedCode: finding.affectedCode ? 1 : 0,

    affectedCodeLength: soft(finding.affectedCode?.length ?? 0),
    summaryLength: soft(finding.finding?.length ?? 0),

    // Anchored on the basename where possible, so a repository that happens
    // to live under /docs does not mark every file as documentation.
    inDocumentation: /\.(md|markdown|txt|rst|adoc)$/.test(path) ? 1 : 0,
    inTestCode: /(^|\/|[.-])(test|tests|spec|fixture|fixtures|mock|mocks|e2e)([./-]|$)/.test(path)
      ? 1
      : 0,
    inConfig: /\.(json|ya?ml|toml|ini|env|conf|cfg|properties|tf|bat|npmrc)$/.test(path) ? 1 : 0,
    inVendored: /(^|\/)(node_modules|vendor|dist|build)\/|\.min\./.test(path) ? 1 : 0,
    inSecurityPath: /(auth|login|session|token|crypt|password|secret|admin|payment)/.test(path)
      ? 1
      : 0,

    isInjectionFamily: INJECTION_CWE.has(cwe) ? 1 : 0,
    isCredential: CREDENTIAL_CWE.has(cwe) ? 1 : 0,
    isCrypto: CRYPTO_CWE.has(cwe) ? 1 : 0,

    findingsInSameFile: soft(context.findingsInSameFile ?? 1),
  };
}

/** The vector, in FEATURE_NAMES order. */
export function toVector(features: Features): number[] {
  return FEATURE_NAMES.map((name) => features[name]);
}
