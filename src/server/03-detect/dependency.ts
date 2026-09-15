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
import { reportSeverity, scoreVector, type CvssScore } from "../../lib/cvss.js";
import { kevEntryFor } from "./kev.js";
import { nvdEnabled, nvdVector } from "./nvd.js";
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

/**
 * Map an advisory to one of the five severities the schema permits.
 *
 * Three sources, in descending order of how checkable they are:
 *
 *   1. a CVSS vector from OSV, scored with the published formula (L.9)
 *   2. the same, fetched from NVD when OSV had none and a key is configured
 *   3. the named level a database assigned, which cannot be recomputed
 *
 * Returns the score alongside the severity so the finding can show its
 * working. A severity nobody can check is an assertion; a severity with the
 * vector it came from is evidence.
 */
function severityOf(vuln: OsvVuln, extraVector?: string | null): {
  severity: string;
  score: CvssScore | null;
} {
  // CVSS FIRST NOW, WHERE THE NAMED LEVEL USED TO WIN.
  //
  //   The old order preferred database_specific.severity "because it is what
  //   a human assigned". That was a reasonable instinct and it was backwards
  //   once the formula existed: the named level is a four-way band somebody
  //   derived FROM the vector, so preferring it threw away the precision of
  //   the thing it was derived from. A 7.0 and an 8.9 are both "High"; only
  //   one of them is nearly Critical.
  //
  //   The vector is also the auditable artefact. "9.8" can be recomputed by
  //   anybody from a string this tool can show them; "High" cannot be
  //   checked at all.
  const vector =
    vuln.severity?.find((s) => s.type?.startsWith("CVSS"))?.score ?? extraVector ?? null;

  const scored = scoreVector(vector);
  if (scored) return { severity: reportSeverity(scored.severity), score: scored };

  const named = vuln.database_specific?.severity?.toUpperCase();
  if (named === "CRITICAL") return { severity: "Critical", score: null };
  if (named === "HIGH") return { severity: "High", score: null };
  if (named === "MODERATE" || named === "MEDIUM") return { severity: "Medium", score: null };
  if (named === "LOW") return { severity: "Low", score: null };

  // An advisory with NO severity information becomes MEDIUM, not LOW.
  // Absence of a rating is not evidence of harmlessness, and defaulting
  // downward would bury real advisories under the fold.
  return { severity: "Medium", score: null };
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

/**
 * One advisory, reduced to the parts a finding needs, with the hard and
 * network-touching work already done: the CVSS scoring, the optional NVD
 * fetch, and the KEV lookup.
 *
 * WHY THIS IS EXTRACTED
 *   The host package scan (3.18) checks installed pip and npm packages against
 *   the same OSV database this file checks a lockfile against. The version-
 *   matching, severity derivation, NVD fallback and KEV lookup are identical
 *   and subtle; only the sentence that describes WHERE the package came from
 *   differs. Sharing the assessment keeps one place to get the scoring right,
 *   and lets each caller write its own prose.
 */
export interface AdvisoryAssessment {
  /** The CVE alias where there is one, else the OSV id. */
  id: string;
  /** First fixed version OSV knows, for the remediation line. */
  fixed: string | null;
  severity: string;
  /** The KEV entry when CISA lists this as actively exploited, else null. */
  kev: ReturnType<typeof kevEntryFor>;
  /** " CVSS 9.8 Critical (vector)." or "" - the evidence, in the finding. */
  scoreLine: string;
  /** " CISA lists this as actively exploited..." or "". */
  kevLine: string;
}

export async function classifyAdvisory(vuln: OsvVuln): Promise<AdvisoryAssessment> {
  const id = preferredId(vuln);
  const fixed = fixedVersion(vuln);

  // NVD only when OSV gave nothing, and only when a key is configured. See
  // 3.12: a second network request in the middle of an audit somebody is
  // waiting on, asked for the minority of advisories that actually need it.
  const hasOsvVector = Boolean(
    vuln.severity?.find((sev) => sev.type?.startsWith("CVSS"))?.score,
  );
  const fromNvd =
    !hasOsvVector && nvdEnabled() && id.startsWith("CVE-")
      ? await nvdVector(id)
      : null;

  const { severity, score } = severityOf(vuln, fromNvd);

  // KEV is about the world, not about the code: is anybody exploiting this
  // right now. See 3.11 for why that cannot be folded into severity.
  const kev = kevEntryFor(id);

  const scoreLine = score
    ? ` CVSS ${score.score.toFixed(1)} ${score.severity} (${score.vector}${fromNvd ? ", from NVD" : ""}).`
    : "";
  const kevLine = kev
    ? ` CISA lists this as actively exploited, added ${kev.dateAdded}${kev.ransomware ? ", and known to be used in ransomware campaigns" : ""}.`
    : "";

  return { id, fixed, severity, kev, scoreLine, kevLine };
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
      const where = dep.transitive
        ? `It is a transitive dependency, so nothing in your manifest asked for it directly.`
        : `It is a direct dependency.`;

      // The CVSS scoring, NVD fallback and KEV lookup, shared with the host
      // package scan (3.18) so there is one place to get them right.
      const { id, fixed, severity, kev, scoreLine, kevLine } =
        await classifyAdvisory(vuln);

      findings.push({
        finding: `${dep.name} ${dep.version} is affected by ${id}. ${vuln.summary ?? "See the advisory for details."}${scoreLine}${kevLine} ${where}`,
        domain: "Vulnerable Dependency",
        severity,
        // CWE-1395 is the catalogue's own entry for depending on a
        // vulnerable third-party component, which is the weakness here - the
        // specific flaw inside the dependency is the advisory's business.
        cwe: "CWE-1395",
        remediation:
          (fixed
            ? `Upgrade ${dep.name} to ${fixed} or later.${dep.transitive ? " As a transitive dependency it may need an override or a bump to whatever requires it." : ""}`
            : `No fixed version is published yet. Check the advisory for a workaround, or whether the affected code path is reachable from your application.`) +
          // CISA's required action is a real obligation for US federal
          // agencies and a strong hint for everybody else. It is quoted
          // rather than paraphrased.
          (kev ? ` CISA required action, due ${kev.dueDate}: ${kev.requiredAction}` : ""),
        affectedCode: `${dep.name}@${dep.version}`,
        knownExploited: Boolean(kev),
        detector: "dependency",
        // A published advisory naming an affected range, matched by the
        // database that maintains it. Nothing was judged.
        confidence: "certain",
      });
    }
  }

  return { findings, checked: parsed.dependencies.length, skipped: parsed.skipped };
}
