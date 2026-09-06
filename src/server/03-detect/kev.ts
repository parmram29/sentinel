/**
 * ===========================================================================
 *  3.11  CISA KEV - which of these is being exploited right now
 * ===========================================================================
 *
 *  WHAT IT ADDS THAT CVSS CANNOT
 *    CVSS scores how bad a vulnerability WOULD be. It says nothing about
 *    whether anybody is actually using it, and most published CVEs never are.
 *
 *    CISA's Known Exploited Vulnerabilities catalogue is the other half of
 *    that sentence: a US government list of vulnerabilities with confirmed
 *    active exploitation. Federal agencies are bound by deadlines to remediate
 *    what is on it.
 *
 *    So a 7.5 on the KEV list deserves attention before a 9.1 that is not,
 *    and no amount of severity arithmetic can express that, because it is not
 *    a fact about the vulnerability - it is a fact about the world this week.
 *
 *  WHY A SNAPSHOT ON DISK AND NOT A LIVE FETCH
 *    Three reasons, and the third is the one that decides it.
 *
 *      SPEED.       The catalogue is one JSON file of a few thousand entries.
 *                   Loaded once, a lookup is a Set membership test. Fetching
 *                   per audit would add a network round trip to every scan
 *                   to answer a question the file already answers.
 *
 *      OFFLINE.     Phase 7 made this runnable on a machine with no internet.
 *                   A detector that silently degrades when the network is
 *                   away is a detector nobody can trust the output of.
 *
 *      REPRODUCIBLE. THE EVALUATION IS THE REASON. Precision and recall are
 *                   measured against a fixed corpus, and a live feed would
 *                   mean the same corpus scores differently on Tuesday than
 *                   it did on Monday, for reasons that are nothing to do
 *                   with the code. The snapshot has a version and a date, so
 *                   a measurement can say which catalogue it was made
 *                   against.
 *
 *    `npm run kev` refreshes it. That makes updating a deliberate act with a
 *    diff, which is the same argument the rule corpus makes for being a file
 *    rather than a query.
 *
 *  ABSENT IS FINE, AND SILENT
 *    No snapshot means no KEV signal and every other detector behaves exactly
 *    as before. This is enrichment, not a dependency: a fresh clone with no
 *    data file must still audit correctly.
 *
 *  EDIT THIS FILE WHEN
 *    - CISA changes the catalogue's shape (the script pins the fields used)
 */
import fs from "node:fs";
import path from "node:path";
import { envStr } from "../01-config/env.js";

export interface KevEntry {
  cve: string;
  vendorProject: string;
  product: string;
  name: string;
  dateAdded: string;
  /** CISA's remediation deadline for federal agencies. */
  dueDate: string;
  requiredAction: string;
  /** CISA marks entries known to be used in ransomware campaigns. */
  ransomware: boolean;
}

export interface KevCatalogue {
  version: string;
  released: string;
  entries: Map<string, KevEntry>;
}

/**
 * Where `npm run kev` writes, and this reads.
 *
 *  A FUNCTION AND OVERRIDABLE, RATHER THAN A CONSTANT, AND A TEST IS WHY.
 *    Two tests asserted that a known CVE returned nothing. That passed only
 *    because no snapshot existed in the repository - so the moment somebody
 *    followed the documentation and ran `npm run kev`, CI went red on code
 *    nobody had touched. The tests were checking the filesystem rather than
 *    the behaviour.
 *
 *    A test cannot fix that by deleting the file it needs absent: the run
 *    order would decide the result, and the file is one the product tells
 *    people to create. So the path is a setting, and the tests point it
 *    wherever they need.
 *
 *    It earns its place beyond the tests too - a container may well mount
 *    this read-only from somewhere other than the working directory.
 */
export function kevPath(): string {
  return envStr("KEV_PATH", path.join(process.cwd(), "data", "kev.json"));
}

let cache: KevCatalogue | null = null;
let loaded = false;

/**
 * Read the snapshot once.
 *
 * Not at import time: a module that reads a file when it is loaded cannot be
 * imported by a test that has not arranged for the file, and cannot be
 * imported at all in a browser. Same rule the rule corpus follows.
 */
export function kevCatalogue(): KevCatalogue | null {
  if (loaded) return cache;
  loaded = true;

  let raw: string;
  try {
    raw = fs.readFileSync(kevPath(), "utf8");
  } catch {
    // Absent is the normal state of a fresh clone. Not an error, and not
    // worth a warning on every start.
    return (cache = null);
  }

  try {
    const parsed = JSON.parse(raw) as {
      catalogVersion?: string;
      dateReleased?: string;
      vulnerabilities?: Array<Record<string, unknown>>;
    };

    const entries = new Map<string, KevEntry>();
    for (const v of parsed.vulnerabilities ?? []) {
      const cve = String(v.cveID ?? "").toUpperCase();
      if (!cve) continue;
      entries.set(cve, {
        cve,
        vendorProject: String(v.vendorProject ?? ""),
        product: String(v.product ?? ""),
        name: String(v.vulnerabilityName ?? ""),
        dateAdded: String(v.dateAdded ?? ""),
        dueDate: String(v.dueDate ?? ""),
        requiredAction: String(v.requiredAction ?? ""),
        // CISA writes "Known"/"Unknown" here rather than a boolean.
        ransomware: String(v.knownRansomwareCampaignUse ?? "").toLowerCase() === "known",
      });
    }

    return (cache = {
      version: String(parsed.catalogVersion ?? "unknown"),
      released: String(parsed.dateReleased ?? "unknown"),
      entries,
    });
  } catch (err: any) {
    // A corrupt snapshot IS worth saying out loud, unlike a missing one: it
    // means `npm run kev` wrote something wrong, and staying quiet would let
    // the signal disappear without anybody noticing it had.
    console.warn(
      `[Sentinel] ${kevPath()} could not be parsed, so the KEV signal is off: ${err?.message ?? err}`,
    );
    return (cache = null);
  }
}

/** Is this CVE known to be exploited? Accepts any alias shape OSV emits. */
export function kevEntryFor(id: string | null | undefined): KevEntry | null {
  if (!id) return null;
  const catalogue = kevCatalogue();
  if (!catalogue) return null;
  return catalogue.entries.get(String(id).trim().toUpperCase()) ?? null;
}

/** For tests, and for a process that refreshed the file while running. */
export function resetKev(): void {
  cache = null;
  loaded = false;
}
