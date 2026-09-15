/**
 * ===========================================================================
 *  3.19  THE HOST DETECTOR - one audit of the machine Sentinel runs on
 * ===========================================================================
 *
 *  WHAT THIS TIES TOGETHER
 *    Three modules do the work and hold no opinion about each other:
 *      3.15 facts.ts      reads the machine, judges nothing
 *      3.17 posture.ts    judges the facts, reads nothing
 *      3.18 packages.ts   checks the installed packages against OSV
 *    This composes them into the single result the route (7.13) returns: one
 *    list of findings, ranked by expected loss exactly like every other
 *    detector, plus the gaps - the checks that could not run - kept beside the
 *    findings rather than dropped.
 *
 *  WHY THE GAPS RIDE ALONGSIDE THE FINDINGS
 *    A host audit's most dangerous failure is looking clean because it was
 *    blindfolded: ufw needed root, pip was not installed, the socket probe
 *    was denied. facts.ts already distinguishes absent/denied/failed from a
 *    clean result; this preserves that all the way to the response, so the
 *    operator reads "nothing wrong that I could see, and here is what I could
 *    not see" rather than a false all-clear.
 *
 *  ONE GATHER, TWO CONSUMERS
 *    The facts are gathered once and handed to both the posture checks and the
 *    package scan. Probing the machine twice would be slower and could even
 *    disagree with itself if something changed between passes.
 *
 *  DETECTOR = 'host', AND WHY THAT IS ITS OWN SOURCE
 *    Every finding here carries detector 'host', an independent source from
 *    the lockfile 'dependency' scan even where the CWE matches. Phase 11
 *    corroboration treats agreement between independent detectors as evidence,
 *    so keeping host distinct from dependency is what lets "the lockfile and
 *    the installed copy both flag this" mean something later. It is also the
 *    shape a fifth detector (the planned flipper source, see
 *    docs/flipper-integration.md sec 6) slots into unchanged.
 *
 *  EDIT THIS FILE WHEN
 *    - a new host check module is added (compose it in, merge its findings and
 *      gaps, leave the ranking to byRisk)
 */
import type { Finding } from "../../../types.js";
import { byRisk } from "../../../lib/risk.js";
import { gatherHostFacts, everyPostureProbe, type HostFacts } from "./facts.js";
import { assessHost, type PostureGap } from "./posture.js";
import { scanHostPackages } from "./packages.js";

export interface HostAuditResult {
  findings: Finding[];
  /** Checks that could not run, so a blind spot is never a silent pass. */
  gaps: PostureGap[];
  /** Plain facts worth showing even when nothing is wrong with them. */
  summary: Record<string, unknown>;
}

/**
 * Run the whole host audit.
 *
 * `facts` is injectable so the composition can be tested against a machine
 * written down in a fixture rather than the one the test happens to run on -
 * the same reason posture.ts takes facts rather than reading them. In
 * production it is omitted and the facts are gathered here, once.
 */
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

/**
 * Every command and file this audit can touch, in full.
 *
 * The route shows this so an operator can read the exact set before enabling
 * the feature - the same promise everyPermittedCommand() makes for scanners
 * (3.14). It is the fixed set, not an example of it: there is no caller input
 * anywhere in the host audit, so this list is complete by construction.
 */
export function everyHostProbe(): string[] {
  return everyPostureProbe();
}
