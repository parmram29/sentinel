/**
 * ===========================================================================
 *  3.12  NVD - the authoritative CVSS score, when OSV has none
 * ===========================================================================
 *
 *  WHY THIS IS AN ENRICHMENT AND NOT A SOURCE
 *    OSV already returns a CVSS vector for most advisories, and L.9 now
 *    scores it with the published formula. NVD is asked ONLY about the CVEs
 *    where OSV gave nothing, which is a minority.
 *
 *    That ordering matters. OSV data arrives with the advisory in one request
 *    already being made; NVD costs a second request, to a rate-limited
 *    service, in the middle of an audit somebody is waiting on. Using it
 *    first would be paying that cost for information already in hand.
 *
 *  ===========================================================================
 *  WHY IT IS OFF UNLESS SWITCHED ON
 *  ===========================================================================
 *    NVD's public API allows roughly 5 requests per 30 seconds without a key,
 *    and about 50 with one. A lockfile with 40 vulnerable packages would
 *    exceed the anonymous limit immediately, and the failure would not be a
 *    clean error - it would be a slow audit that ends in 403s.
 *
 *    So NVD_API_KEY switches it on. No key, no enrichment, and everything
 *    behaves exactly as it did. That is the honest default: a feature that
 *    only works with a credential should be absent without one rather than
 *    present and failing.
 *
 *    A key is free from nvd.nist.gov and takes a minute to request.
 *
 *  ===========================================================================
 *  WHAT THIS MUST NEVER DO
 *  ===========================================================================
 *    FAIL AN AUDIT. Every failure here - timeout, 403, 503, a shape that
 *    changed - returns null and the advisory keeps the severity it already
 *    had. An enrichment that can break the thing it enriches is a liability,
 *    and NVD has had multi-day outages.
 *
 *    BLOCK FOR LONG. The timeout is deliberately short. A person watching a
 *    spinner does not care that the score would have been more precise.
 *
 *  EDIT THIS FILE WHEN
 *    - NVD publishes a v3 of the REST API (this speaks 2.0)
 */
import { envNum, envStr } from "../01-config/env.js";

const NVD_URL = () =>
  envStr("NVD_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0");

/** Short on purpose. See "must never block for long" above. */
const TIMEOUT_MS = () => envNum("NVD_TIMEOUT_MS", 4_000);

/**
 * Space requests out, because the limit is per window rather than per second.
 *
 *   With a key the documented allowance is about 50 per 30 seconds. 700ms
 *   between requests stays comfortably inside that without needing a token
 *   bucket, and this is a serial path anyway - the audit is already waiting.
 *
 *   Being slightly slower than allowed is the right side to err on. A 403
 *   from NVD costs the enrichment for every remaining package in the file,
 *   not just this one.
 */
const GAP_MS = () => envNum("NVD_GAP_MS", 700);

/** Whether NVD enrichment is available at all. */
export function nvdEnabled(): boolean {
  return Boolean(process.env.NVD_API_KEY?.trim());
}

/**
 * CVE to vector, for this process.
 *
 *   A lockfile can name the same CVE through several packages, and a monorepo
 *   audits many lockfiles in a session. Caching the misses matters as much as
 *   the hits: a CVE NVD does not know about would otherwise be asked for
 *   again on every file, spending the rate limit to be told nothing twice.
 */
const cache = new Map<string, string | null>();

let lastRequest = 0;

async function pace(): Promise<void> {
  const wait = lastRequest + GAP_MS() - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  lastRequest = Date.now();
}

/**
 * The CVSS v3.1 vector NVD publishes for a CVE, or null.
 *
 * Null covers every reason: not enabled, not found, rate limited, timed out,
 * or scored only under CVSS v2. The caller cannot act differently on any of
 * them, and pretending to distinguish them would invite code that tries.
 */
export async function nvdVector(cve: string): Promise<string | null> {
  if (!nvdEnabled()) return null;
  if (!/^CVE-\d{4}-\d{4,}$/i.test(cve)) return null;

  const key = cve.toUpperCase();
  if (cache.has(key)) return cache.get(key)!;

  await pace();

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(`${NVD_URL()}?cveId=${encodeURIComponent(key)}`, {
      headers: { apiKey: process.env.NVD_API_KEY!.trim() },
      signal: controller.signal,
    });

    if (!res.ok) {
      // Not cached as a miss. A 403 is rate limiting and a 503 is an outage;
      // both are about this moment rather than about this CVE, and caching
      // them would poison the result for the rest of the process.
      return null;
    }

    const body = (await res.json()) as any;
    const metrics = body?.vulnerabilities?.[0]?.cve?.metrics;

    // v3.1 first, then v3.0. v2 is deliberately ignored: L.9 scores the v3
    // formula only, and a v2 vector run through it would produce a confident
    // number that is not the score.
    const vector =
      metrics?.cvssMetricV31?.[0]?.cvssData?.vectorString ??
      metrics?.cvssMetricV30?.[0]?.cvssData?.vectorString ??
      null;

    cache.set(key, vector ?? null);
    return vector ?? null;
  } catch {
    // Timeout or network. Same treatment as a 403, and for the same reason.
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** For tests, and for a long-lived process that should not hold this forever. */
export function resetNvd(): void {
  cache.clear();
  lastRequest = 0;
}
