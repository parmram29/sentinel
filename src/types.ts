/** Who produced a finding. See migration 180 for why this is recorded. */
export type Detector = "model" | "dependency" | "secret" | "scanner" | "host";

/**
 * How much the finding can be relied on.
 *
 *   certain   mechanically verifiable - a known key prefix, a lockfile
 *             version inside a published affected range. No judgement.
 *   probable  a considered opinion that could be wrong.
 *
 * Everything the model produces is probable, however confident it sounded.
 */
export type Confidence = "certain" | "probable";

export interface Finding {
  finding: string;
  domain: string;
  severity: string;
  remediation: string;
  affectedCode?: string;
  detailedSteps?: string[];

  /** 1-based, inclusive. Absent when the detector cannot place it. */
  lineStart?: number;
  lineEnd?: number;

  /**
   * MITRE CWE identifier, "CWE-89" form.
   *
   * The public catalogue, so a finding can be cross-referenced against
   * another tool or a labelled corpus instead of only against itself. The
   * previous instruction forbade naming any taxonomy and asked for opaque
   * section numbers, which made findings uncheckable and made measuring
   * accuracy impossible.
   */
  cwe?: string;

  /**
   * On CISA's Known Exploited Vulnerabilities catalogue (3.11).
   *
   * NOT A SEVERITY. Severity says how bad this would be; this says somebody
   * is doing it. Most published CVEs are never exploited, so a moderate one
   * that IS deserves attention ahead of a worse one that is not, and no
   * arrangement of CVSS metrics can express that - it is a fact about the
   * world this week rather than about the vulnerability.
   *
   * Carried on the finding rather than looked up during ranking because the
   * ranking also runs in the browser (L.5), which has no catalogue.
   */
  knownExploited?: boolean;

  /** Defaults to "model" / "probable" when a producer does not say. */
  detector?: Detector;
  confidence?: Confidence;
}

export interface ManagementSummary {
  complianceStatus: string;
  legalJurisdiction: string;
  executiveActionRequired: string;
  auditTrailId: string;
}

export interface AuditResult {
  isSecure: boolean;
  Secure: boolean;
  findings: Finding[];
  seniorDeveloperTips: string[];
  managementSummary: ManagementSummary;
}

export interface CliExecutionResult {
  stdout: string;
  stderr: string;
  error: string | null;
}

export interface HistoryEntry {
  id: string;
  timestamp: number;
  trailId: string;
  complianceStatus: string;
  isSecure: boolean;
  findingCount: number;
  inputSummary: string;
  result: AuditResult;
  /** Groups entries audited as part of the same upload session. */
  sessionId?: string;
  /** Which file this entry covers, when it came from a folder upload. */
  filePath?: string;
}

/**
 * One file from an upload, kept separate rather than concatenated so it can be
 * browsed and audited on its own. Concatenating a folder produced a payload too
 * large to audit and impossible to navigate.
 */
export interface LoadedFile {
  path: string;
  content: string;
  size: number;
  status: "pending" | "auditing" | "done" | "error";
  /** Findings for this file once audited, so results survive switching files. */
  result?: AuditResult;
  error?: string;
}
