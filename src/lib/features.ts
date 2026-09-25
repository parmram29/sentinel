
import type { Finding } from "../types.js";


export interface Features {
  
  severityWeight: number;
  
  isCertain: number;
  
  isDeterministic: number;

  
  hasCwe: number;
  
  hasLineNumbers: number;
  
  hasAffectedCode: number;

  
  affectedCodeLength: number;
  
  summaryLength: number;

  
  
  
  
  
  inDocumentation: number;
  
  inTestCode: number;
  
  inConfig: number;
  
  inVendored: number;
  
  inSecurityPath: number;

  
  
  isInjectionFamily: number;
  
  isCredential: number;
  
  isCrypto: number;

  
  findingsInSameFile: number;
}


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


const INJECTION_CWE = new Set(["CWE-89", "CWE-78", "CWE-79", "CWE-95", "CWE-943", "CWE-90"]);
const CREDENTIAL_CWE = new Set(["CWE-798", "CWE-259", "CWE-321", "CWE-522"]);
const CRYPTO_CWE = new Set(["CWE-327", "CWE-328", "CWE-330", "CWE-338", "CWE-916"]);


const soft = (n: number) => Math.log1p(Math.max(0, n));

export interface FeatureContext {
  
  sourceLabel?: string;
  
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


export function toVector(features: Features): number[] {
  return FEATURE_NAMES.map((name) => features[name]);
}
