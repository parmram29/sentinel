
export type Detector = "model" | "dependency" | "secret" | "scanner" | "host";


export type Confidence = "certain" | "probable";

export interface Finding {
  finding: string;
  domain: string;
  severity: string;
  remediation: string;
  affectedCode?: string;
  detailedSteps?: string[];

  
  lineStart?: number;
  lineEnd?: number;

  
  cwe?: string;

  
  knownExploited?: boolean;


  detector?: Detector;
  confidence?: Confidence;

  // Only populated when a finding is read back from a stored inspection
  // (inspection.ts's weaknessesFor) - absent on a freshly-generated audit
  // report, which has no weakness_identity row yet at the point this type
  // is first built. Lets a tenant's own history/triage screen act on a
  // specific finding without a second round trip to look its id up.
  weaknessIdentityId?: number;
  triage?: string | null;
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
  
  sessionId?: string;
  
  filePath?: string;
}


export interface LoadedFile {
  path: string;
  content: string;
  size: number;
  status: "pending" | "auditing" | "done" | "error";
  
  result?: AuditResult;
  error?: string;
}
