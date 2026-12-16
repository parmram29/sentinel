
import { envStr, envNum } from "../01-config/env.js";
import type { Finding } from "../../types.js";
import { reportSeverity, scoreVector, type CvssScore } from "../../lib/cvss.js";
import { kevEntryFor } from "./kev.js";
import { nvdEnabled, nvdVector } from "./nvd.js";
import { parseLockfile, type Dependency, type Ecosystem } from "./lockfile.js";

const OSV_URL = () => envStr("OSV_BASE_URL", "https://api.osv.dev");


export const DEPENDENCY_SCAN = envStr("DEPENDENCY_SCAN", "false") === "true";


const BATCH_SIZE = 100;

const TIMEOUT_MS = () => envNum("OSV_TIMEOUT_MS", 8_000);

interface OsvSeverity {
  type?: string;
  score?: string;
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: OsvSeverity[];
  database_specific?: { severity?: string };
  affected?: Array<{
    ranges?: Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>;
  }>;
}


function severityOf(vuln: OsvVuln, extraVector?: string | null): {
  severity: string;
  score: CvssScore | null;
} {
  
  
  
  
  
  
  
  
  
  
  
  
  const vector =
    vuln.severity?.find((s) => s.type?.startsWith("CVSS"))?.score ?? extraVector ?? null;

  const scored = scoreVector(vector);
  if (scored) return { severity: reportSeverity(scored.severity), score: scored };

  const named = vuln.database_specific?.severity?.toUpperCase();
  if (named === "CRITICAL") return { severity: "Critical", score: null };
  if (named === "HIGH") return { severity: "High", score: null };
  if (named === "MODERATE" || named === "MEDIUM") return { severity: "Medium", score: null };
  if (named === "LOW") return { severity: "Low", score: null };

  
  
  
  return { severity: "Medium", score: null };
}


function fixedVersion(vuln: OsvVuln): string | null {
  for (const affected of vuln.affected ?? []) {
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) return event.fixed;
      }
    }
  }
  return null;
}


function preferredId(vuln: OsvVuln): string {
  return vuln.aliases?.find((a) => a.startsWith("CVE-")) ?? vuln.id;
}

async function postJson(path: string, body: unknown): Promise<any> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());
  try {
    const res = await fetch(`${OSV_URL()}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`OSV responded ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}


export async function queryOsv(deps: Dependency[]): Promise<Map<string, OsvVuln[]>> {
  const byPackage = new Map<string, OsvVuln[]>();
  if (deps.length === 0) return byPackage;

  for (let i = 0; i < deps.length; i += BATCH_SIZE) {
    const batch = deps.slice(i, i + BATCH_SIZE);

    const response = await postJson("/v1/querybatch", {
      queries: batch.map((d) => ({
        
        package: { name: d.name, ecosystem: d.ecosystem },
        version: d.version,
      })),
    });

    const results: Array<{ vulns?: Array<{ id: string }> }> = response?.results ?? [];

    for (let j = 0; j < batch.length; j++) {
      const ids = results[j]?.vulns?.map((v) => v.id) ?? [];
      if (ids.length === 0) continue;

      const full: OsvVuln[] = [];
      for (const id of ids) {
        try {
          const detail = await fetchVuln(id);
          if (detail) full.push(detail);
        } catch {
          
          
          
          full.push({ id });
        }
      }

      byPackage.set(`${batch[j].name}@${batch[j].version}`, full);
    }
  }

  return byPackage;
}

async function fetchVuln(id: string): Promise<OsvVuln | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());
  try {
    const res = await fetch(`${OSV_URL()}/v1/vulns/${encodeURIComponent(id)}`, {
      signal: controller.signal,
    });
    if (!res.ok) return null;
    return (await res.json()) as OsvVuln;
  } finally {
    clearTimeout(timer);
  }
}


export interface AdvisoryAssessment {
  
  id: string;
  
  fixed: string | null;
  severity: string;
  
  kev: ReturnType<typeof kevEntryFor>;
  
  scoreLine: string;
  
  kevLine: string;
}

export async function classifyAdvisory(vuln: OsvVuln): Promise<AdvisoryAssessment> {
  const id = preferredId(vuln);
  const fixed = fixedVersion(vuln);

  
  
  
  const hasOsvVector = Boolean(
    vuln.severity?.find((sev) => sev.type?.startsWith("CVSS"))?.score,
  );
  const fromNvd =
    !hasOsvVector && nvdEnabled() && id.startsWith("CVE-")
      ? await nvdVector(id)
      : null;

  const { severity, score } = severityOf(vuln, fromNvd);

  
  
  const kev = kevEntryFor(id);

  const scoreLine = score
    ? ` CVSS ${score.score.toFixed(1)} ${score.severity} (${score.vector}${fromNvd ? ", from NVD" : ""}).`
    : "";
  const kevLine = kev
    ? ` CISA lists this as actively exploited, added ${kev.dateAdded}${kev.ransomware ? ", and known to be used in ransomware campaigns" : ""}.`
    : "";

  return { id, fixed, severity, kev, scoreLine, kevLine };
}

// What a finding's remediation prose says ("upgrade lodash to 4.17.21") as
// data a program can act on, for 06-github/remediate.ts (7.15). Kept
// separate from Finding rather than widening it, because every other
// caller of scanDependencies has no use for this and no reason to carry it.
export interface DependencyRemediation {
  package: string;
  ecosystem: Ecosystem;
  currentVersion: string;
  fixedVersion: string;
  transitive: boolean;
  advisoryId: string;
}

export interface DependencyScanResult {
  findings: Finding[];
  remediations: DependencyRemediation[];

  checked: number;
  skipped: Array<{ raw: string; reason: string }>;
}


export async function scanDependencies(
  filename: string,
  source: string,
): Promise<DependencyScanResult> {
  const empty: DependencyScanResult = {
    findings: [],
    remediations: [],
    checked: 0,
    skipped: [],
  };
  if (!DEPENDENCY_SCAN) return empty;

  const parsed = parseLockfile(filename, source);
  if (!parsed || parsed.dependencies.length === 0) {
    return { ...empty, skipped: parsed?.skipped ?? [] };
  }

  let advisories: Map<string, OsvVuln[]>;
  try {
    advisories = await queryOsv(parsed.dependencies);
  } catch (err) {
    console.warn(
      `[Sentinel] dependency scan skipped: ${err instanceof Error ? err.message : err}`,
    );
    return { ...empty, skipped: parsed.skipped };
  }

  const findings: Finding[] = [];
  const remediations: DependencyRemediation[] = [];

  for (const dep of parsed.dependencies) {
    const vulns = advisories.get(`${dep.name}@${dep.version}`);
    if (!vulns || vulns.length === 0) continue;

    for (const vuln of vulns) {
      const where = dep.transitive
        ? `It is a transitive dependency, so nothing in your manifest asked for it directly.`
        : `It is a direct dependency.`;



      const { id, fixed, severity, kev, scoreLine, kevLine } =
        await classifyAdvisory(vuln);

      if (fixed) {
        remediations.push({
          package: dep.name,
          ecosystem: dep.ecosystem,
          currentVersion: dep.version,
          fixedVersion: fixed,
          transitive: dep.transitive,
          advisoryId: id,
        });
      }

      findings.push({
        finding: `${dep.name} ${dep.version} is affected by ${id}. ${vuln.summary ?? "See the advisory for details."}${scoreLine}${kevLine} ${where}`,
        domain: "Vulnerable Dependency",
        severity,
        
        
        
        cwe: "CWE-1395",
        remediation:
          (fixed
            ? `Upgrade ${dep.name} to ${fixed} or later.${dep.transitive ? " As a transitive dependency it may need an override or a bump to whatever requires it." : ""}`
            : `No fixed version is published yet. Check the advisory for a workaround, or whether the affected code path is reachable from your application.`) +
          
          
          
          (kev ? ` CISA required action, due ${kev.dueDate}: ${kev.requiredAction}` : ""),
        affectedCode: `${dep.name}@${dep.version}`,
        knownExploited: Boolean(kev),
        detector: "dependency",
        
        
        confidence: "certain",
      });
    }
  }

  return {
    findings,
    remediations,
    checked: parsed.dependencies.length,
    skipped: parsed.skipped,
  };
}
