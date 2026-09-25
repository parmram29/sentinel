
import type { Finding } from "../../../types.js";
import { byRisk } from "../../../lib/risk.js";
import { gatherHostFacts, everyPostureProbe, type HostFacts } from "./facts.js";
import { assessHost, type PostureGap } from "./posture.js";
import { scanHostPackages } from "./packages.js";

export interface HostAuditResult {
  findings: Finding[];
  
  gaps: PostureGap[];
  
  summary: Record<string, unknown>;
}


export async function auditHost(facts?: HostFacts): Promise<HostAuditResult> {
  const f = facts ?? (await gatherHostFacts());

  const posture = assessHost(f);
  const packages = await scanHostPackages(f);

  const findings = byRisk([...posture.findings, ...packages.findings]);
  const gaps = [...posture.gaps, ...packages.gaps];

  return {
    findings,
    gaps,
    summary: {
      ...posture.summary,
      packagesChecked: packages.checked,
      findings: findings.length,
      gaps: gaps.length,
    },
  };
}


export function everyHostProbe(): string[] {
  return everyPostureProbe();
}
