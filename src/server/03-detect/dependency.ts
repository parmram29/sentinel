/**
 * ===========================================================================
 *  3.11  DEPENDENCY ADVISORIES - the vulnerabilities nobody wrote
 * ===========================================================================
 *
 *  WHY THIS MATTERS MORE THAN THE CODE AUDIT
 *    Most vulnerabilities in a modern application are not in the code its
 *    authors wrote. They are in the hundreds of packages underneath it, most
 *    of which nobody chose, appear in no manifest, and were pulled in because
 *    something else wanted them.
 *
 *    A language model cannot find these. Not because it is bad at reading,
 *    but because the information is not in the file: knowing that lodash
 *    4.17.15 is affected by CVE-2020-8203 requires a published advisory
 *    database, not reasoning. Asking a model produces a confident guess from
 *    whenever its training stopped, which is the worst of both worlds - it
 *    sounds authoritative and it is out of date by construction.
 *
 *  WHY OSV
 *    Open Source Vulnerabilities is Google's aggregator: it pulls in GitHub
 *    Security Advisories, PyPA, RustSec, the Go database and others under one
 *    schema. It is free, needs no key, and does the version-range matching
 *    server-side - which is the part everyone gets wrong, because "is 4.17.15
 *    inside >=4.0.0 <4.17.19" is deceptively hard once pre-release tags,
 *    epochs and ecosystem-specific ordering are involved.
 *
 *    Findings from here are confidence 'certain'. A published advisory naming
 *    an affected range, matched by the database that maintains it, is not an
 *    opinion.
 *
 *  THE PRIVACY PROBLEM, WHICH IS REAL AND IS NOT GLOSSED OVER
 *    Checking dependencies means sending a list of them to a third party.
 *    That list is not nothing: it identifies the frameworks, the database
 *    driver, the auth library and the payment provider of whoever is being
 *    audited, and for a private repository that is information the owner
 *    probably assumed stayed private.
 *
 *    So:
 *      - it is OFF by default, and turned on with DEPENDENCY_SCAN=true
 *      - only names and versions are sent, never the lockfile, never a path,
 *        never repository or file names
 *      - the request carries no identifier, so queries cannot be correlated
 *        into a profile of one caller over time
 *
 *    A security tool that quietly exfiltrates its users' dependency graph to
 *    a third party would be a poor advertisement for itself, whatever the
 *    benefit.
 *
 *  EDIT THIS FILE WHEN
 *    - a new ecosystem is supported (3.10 parses it, this maps it)
 */
import { envStr, envNum } from "../01-config/env.js";
import type { Finding } from "../../types.js";
import { parseLockfile, type Dependency } from "./lockfile.js";

const OSV_URL = () => envStr("OSV_BASE_URL", "https://api.osv.dev");

/** Off unless explicitly enabled. See the privacy note above. */
export const DEPENDENCY_SCAN = envStr("DEPENDENCY_SCAN", "false") === "true";

/**
 * OSV accepts up to 1000 queries per batch. This is far lower on purpose: a
 * smaller batch fails smaller, retries cheaper, and keeps one slow request
 * from stalling a whole audit.
 */
const BATCH_SIZE = 100;

const TIMEOUT_MS = () => envNum("OSV_TIMEOUT_MS", 8_000);

interface OsvSeverity {
  type?: string;
  score?: string;
}

interface OsvVuln {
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

/**
 * Map an advisory to one of the five severities the schema permits.
 *
 * OSV reports severity two ways and neither is guaranteed present. The named
 * level from GitHub is preferred because it is what a human assigned; the
 * CVSS vector is parsed only for its base score when no name is given.
 *
 * An advisory with NO severity information becomes MEDIUM, not LOW. Absence
 * of a rating is not evidence of harmlessness, and defaulting downward would
 * bury real advisories under the fold.
 */
function severityOf(vuln: OsvVuln): string {
  const named = vuln.database_specific?.severity?.toUpperCase();
  if (named === "CRITICAL") return "Critical";
  if (named === "HIGH") return "High";
  if (named === "MODERATE" || named === "MEDIUM") return "Medium";
  if (named === "LOW") return "Low";

  const cvss = vuln.severity?.find((s) => s.type?.startsWith("CVSS"))?.score;
  if (cvss) {
    // A CVSS v3 vector string, not a number. The score is not in it - it is
    // computed from it - so rather than reimplementing the CVSS formula and
    // getting it subtly wrong, the attack-vector and impact metrics stand in
    // for a rough band.
    const critical = /\/AV:N\/AC:L\/PR:N\/UI:N\/S:[UC]\/C:H\/I:H\/A:H/.test(cvss);
    if (critical) return "Critical";
    if (/C:H|I:H|A:H/.test(cvss)) return "High";
    return "Medium";
  }

  return "Medium";
}

/** The first fixed version OSV knows about, for the remediation line. */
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

/** Prefer the CVE alias: it is the identifier people can look up anywhere. */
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

/**
 * Ask OSV which of these dependencies have advisories.
 *
 * Two round trips by design. querybatch answers "which of these has
 * anything" for a hundred packages at once but returns only identifiers;
 * the details come from a second call, made ONLY for the ones that matched.
 * On a clean lockfile that second call never happens, which is the common
 * case and the one worth optimising.
 */
export async function queryOsv(deps: Dependency[]): Promise<Map<string, OsvVuln[]>> {
  const byPackage = new Map<string, OsvVuln[]>();
  if (deps.length === 0) return byPackage;

  for (let i = 0; i < deps.length; i += BATCH_SIZE) {
    const batch = deps.slice(i, i + BATCH_SIZE);

    const response = await postJson("/v1/querybatch", {
      queries: batch.map((d) => ({
        // Names and versions. Nothing else leaves this machine.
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
          // One advisory that will not load must not lose the other
          // findings in the batch. A partial answer is worth more than an
          // error, and the ones that did load are still true.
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

export interface DependencyScanResult {
  findings: Finding[];
  /** How many packages were actually checked, for the report. */
  checked: number;
  skipped: Array<{ raw: string; reason: string }>;
}

/**
 * Scan a lockfile for known-vulnerable dependencies.
 *
 * Returns an empty result rather than throwing when the scan is disabled, the
 * file is not a lockfile, or OSV is unreachable. A dependency check is an
 * enhancement to an audit, and an audit that fails entirely because a third
 * party is down would be a worse tool than one that says nothing.
 */
export async function scanDependencies(
  filename: string,
  source: string,
): Promise<DependencyScanResult> {
  const empty: DependencyScanResult = { findings: [], checked: 0, skipped: [] };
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

  for (const dep of parsed.dependencies) {
    const vulns = advisories.get(`${dep.name}@${dep.version}`);
    if (!vulns || vulns.length === 0) continue;

    for (const vuln of vulns) {
      const id = preferredId(vuln);
      const fixed = fixedVersion(vuln);
      const where = dep.transitive
        ? `It is a transitive dependency, so nothing in your manifest asked for it directly.`
        : `It is a direct dependency.`;

      findings.push({
        finding: `${dep.name} ${dep.version} is affected by ${id}. ${vuln.summary ?? "See the advisory for details."} ${where}`,
        domain: "Vulnerable Dependency",
        severity: severityOf(vuln),
        // CWE-1395 is the catalogue's own entry for depending on a
        // vulnerable third-party component, which is the weakness here - the
        // specific flaw inside the dependency is the advisory's business.
        cwe: "CWE-1395",
        remediation: fixed
          ? `Upgrade ${dep.name} to ${fixed} or later.${dep.transitive ? " As a transitive dependency it may need an override or a bump to whatever requires it." : ""}`
          : `No fixed version is published yet. Check the advisory for a workaround, or whether the affected code path is reachable from your application.`,
        affectedCode: `${dep.name}@${dep.version}`,
        detector: "dependency",
        // A published advisory naming an affected range, matched by the
        // database that maintains it. Nothing was judged.
        confidence: "certain",
      });
    }
  }

  return { findings, checked: parsed.dependencies.length, skipped: parsed.skipped };
}
