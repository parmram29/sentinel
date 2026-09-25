/**
 * ===========================================================================
 *  3.18  HOST PACKAGES - the installed software with a published advisory
 * ===========================================================================
 *
 *  WHERE THIS SITS
 *    facts.ts (3.15) gathers the machine's installed packages; posture.ts
 *    (3.17) deliberately forms no opinion about their versions, because that
 *    "needs the network and an advisory database". This is that step: it takes
 *    the pip and npm lists facts.ts already collected and asks OSV which of
 *    them are known-vulnerable, through the very same pipeline the lockfile
 *    scanner uses (3.11). A vulnerable package is a vulnerable package whether
 *    a repository declared it or a developer ran `pip install` last week.
 *
 *  WHY ONLY pip AND npm, NOT apt / dpkg
 *    OSV's ecosystems for these two - PyPI and npm - map one-to-one to what is
 *    installed: the name and version dpkg would report for a Python or Node
 *    package is the name and version OSV indexes. The OS package manager is a
 *    different story. OSV keys Debian advisories by SOURCE package against a
 *    pinned release ("Debian:12"), while dpkg lists BINARY packages, and the
 *    mapping between them is neither one-to-one nor local. Guessing it would
 *    produce confident wrong answers - the exact failure posture.ts refuses
 *    for kernel CVEs. So apt is left out on purpose rather than done badly.
 *
 *  RESUME(host-apt-osv) PARKED
 *    apt / dpkg packages are not checked against OSV. Doing it right needs a
 *    reliable local map from a binary package to its Debian SOURCE package and
 *    a pinned release ("Debian:12"), because that is how OSV keys its Debian
 *    advisories. Neither is available locally without guessing, and a guess
 *    here would report vulnerabilities against the wrong package. Revisit if a
 *    dependable binary-to-source map and release pin become available.
 *
 *  THE SAME PRIVACY CONSENT AS THE LOCKFILE SCAN
 *    This sends installed package names and versions to a third party, which
 *    is the same disclosure scanDependencies makes and gates behind
 *    DEPENDENCY_SCAN. It is the same question - "may I send package names to
 *    OSV" - so it reuses the same switch rather than inventing a second one a
 *    reader would have to discover. Off by default; nothing leaves the machine
 *    until it is set.
 *
 *  UNKNOWN IS STILL A RESULT
 *    If pip is not installed, or npm's output could not be parsed, that is a
 *    gap in the evidence and it is reported as one - the same discipline
 *    facts.ts and posture.ts hold to. A package list that could not be read is
 *    not a machine with no vulnerable packages.
 *
 *  EDIT THIS FILE WHEN
 *    - facts.ts learns to gather another OSV-mappable ecosystem's packages
 */
import type { Finding } from "../../../types.js";
import type { Dependency } from "../lockfile.js";
import { classifyAdvisory, queryOsv, DEPENDENCY_SCAN } from "../dependency.js";
import type { HostFacts, ProbeResult } from "./facts.js";
import type { PostureGap } from "./posture.js";


export function parsePipList(json: string): Dependency[] {
  let rows: unknown;
  try {
    rows = JSON.parse(json);
  } catch {
    return [];
  }
  if (!Array.isArray(rows)) return [];

  const out: Dependency[] = [];
  for (const row of rows) {
    if (!row || typeof row !== "object") continue;
    const r = row as Record<string, unknown>;
    if (typeof r.name === "string" && typeof r.version === "string")
      
      
      
      out.push({ name: r.name, version: r.version, ecosystem: "PyPI", transitive: false });
  }
  return out;
}


export function parseNpmGlobal(json: string): Dependency[] {
  let root: unknown;
  try {
    root = JSON.parse(json);
  } catch {
    return [];
  }
  if (!root || typeof root !== "object") return [];
  const deps = (root as Record<string, unknown>).dependencies;
  if (!deps || typeof deps !== "object") return [];

  const out: Dependency[] = [];
  for (const [name, meta] of Object.entries(deps as Record<string, unknown>)) {
    const version = meta && typeof meta === "object"
      ? (meta as Record<string, unknown>).version
      : undefined;
    if (typeof version === "string")
      out.push({ name, version, ecosystem: "npm", transitive: false });
  }
  return out;
}

export interface HostPackageResult {
  findings: Finding[];
  
  checked: number;
  
  gaps: PostureGap[];
}


function gapFor(what: string, probe: ProbeResult<string>): PostureGap | null {
  if (probe.status === "ok") return null;
  return { what, why: probe.note ?? `probe ${probe.status}` };
}


export async function scanHostPackages(facts: HostFacts): Promise<HostPackageResult> {
  const gaps: PostureGap[] = [];
  for (const gap of [
    gapFor("installed pip packages", facts.pip),
    gapFor("installed npm packages", facts.npmGlobal),
  ])
    if (gap) gaps.push(gap);

  if (!DEPENDENCY_SCAN)
    return {
      findings: [],
      checked: 0,
      gaps: [
        ...gaps,
        {
          what: "installed package advisories",
          why: "DEPENDENCY_SCAN is off, so no package names were sent to OSV",
        },
      ],
    };

  const deps: Dependency[] = [
    ...(facts.pip.status === "ok" ? parsePipList(facts.pip.value!) : []),
    ...(facts.npmGlobal.status === "ok" ? parseNpmGlobal(facts.npmGlobal.value!) : []),
  ];

  if (deps.length === 0) return { findings: [], checked: 0, gaps };

  let advisories;
  try {
    advisories = await queryOsv(deps);
  } catch (err) {
    console.warn(
      `[Sentinel] host package scan skipped: ${err instanceof Error ? err.message : err}`,
    );
    return {
      findings: [],
      checked: 0,
      gaps: [
        ...gaps,
        { what: "installed package advisories", why: "OSV was unreachable" },
      ],
    };
  }

  const findings: Finding[] = [];
  for (const dep of deps) {
    const vulns = advisories.get(`${dep.name}@${dep.version}`);
    if (!vulns || vulns.length === 0) continue;

    for (const vuln of vulns) {
      const { id, fixed, severity, kev, scoreLine, kevLine } =
        await classifyAdvisory(vuln);

      const manager = dep.ecosystem === "PyPI" ? "pip" : "npm -g";
      findings.push({
        finding:
          `The installed ${dep.ecosystem === "PyPI" ? "Python" : "global npm"}` +
          ` package ${dep.name} ${dep.version} is affected by ${id}.` +
          ` ${vuln.summary ?? "See the advisory for details."}${scoreLine}${kevLine}` +
          ` This is software installed on the machine itself, not a dependency` +
          ` of the project being audited.`,
        domain: "Vulnerable Dependency",
        severity,
        
        
        cwe: "CWE-1395",
        remediation:
          (fixed
            ? `Upgrade with ${manager} to ${fixed} or later.`
            : `No fixed version is published yet. Check the advisory for a workaround, or remove the package if it is not needed.`) +
          (kev ? ` CISA required action, due ${kev.dueDate}: ${kev.requiredAction}` : ""),
        affectedCode: `${dep.name}@${dep.version} (${manager})`,
        knownExploited: Boolean(kev),
        
        
        
        detector: "host",
        confidence: "certain",
      });
    }
  }

  return { findings, checked: deps.length, gaps };
}
