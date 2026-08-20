export interface Finding {
  finding: string;
  domain: string;
  severity: string;
  remediation: string;
  affectedCode?: string;
  detailedSteps?: string[];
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
