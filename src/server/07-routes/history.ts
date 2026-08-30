/**
 * ===========================================================================
 *  7.8  GET /api/history and /api/history/:ref - past reports, from the server
 * ===========================================================================
 *
 *  WHAT THIS REPLACES
 *    src/client/05-history/useAuditHistory.ts keeps the last 50 reports in
 *    localStorage. That has three consequences the browser hides well:
 *
 *      1. Clearing site data destroys the audit trail.
 *      2. History does not follow the analyst to another machine.
 *      3. The server - the only thing that can enforce anything - has never
 *         heard of it.
 *
 *    For a tool whose output is a compliance report, a history that a browser
 *    setting can silently delete is not an audit trail.
 *
 *  WHY IT READS A VIEW FOR FINDINGS
 *    weakness_digest (migration 120.1) does not expose offending_code, the
 *    fragment of somebody's private source. A history screen has no need of
 *    it, so it cannot reach one - a leak would require deliberately changing
 *    a query rather than forgetting a column in a SELECT *.
 *
 *  WHY PAGINATION IS NOT OPTIONAL
 *    "Return everything" works until the day it does not, and that day
 *    arrives without warning on the request that finally has ten thousand
 *    rows behind it. A limit and an offset from the start cost one line each.
 *
 *  EDIT THIS FILE WHEN
 *    - history needs different fields or filters
 */
import type { Request, Response } from "express";
import { hasDatabase } from "../02-data/pool.js";
import { inspectionByRef, inspectionHistory } from "../02-data/inspection.js";

const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 100;

/**
 * Clamp rather than reject.
 *
 * A caller asking for 10,000 rows has made a reasonable request of an
 * unreasonable size. Returning 100 and saying so is more useful than an error
 * telling them to ask again - and the clamp is what stops one query holding
 * the pool open while it builds a response nobody can read.
 */
function readLimit(raw: unknown): number {
  const n = Number.parseInt(String(raw ?? ""), 10);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_LIMIT;
  return Math.min(n, MAX_LIMIT);
}

function readOffset(raw: unknown): number {
  const n = Number.parseInt(String(raw ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

export async function historyRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    // Not an error. Before this change there was no server-side history at
    // all, and the browser still has its own copy. Saying so plainly lets the
    // client decide, rather than making it guess from an empty list whether
    // there is genuinely nothing or the feature is simply off.
    return res.json({
      total: 0,
      items: [],
      available: false,
      note: "Server-side history requires DATABASE_URL. The browser's local history is unaffected.",
    });
  }

  const limit = readLimit(req.query.limit);
  const offset = readOffset(req.query.offset);

  // analystId is null until Phase 2 owns identity, which means this currently
  // returns every inspection rather than only the caller's. That is correct
  // for a single-operator deployment and MUST change when accounts exist -
  // returning one analyst's findings to another would be a serious leak.
  const page = await inspectionHistory(null, limit, offset);

  res.json({
    ...page,
    available: true,
    limit,
    offset,
    hasMore: offset + page.items.length < page.total,
    nextOffset: offset + page.items.length,
  });
}

export async function historyItemRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.status(404).json({ error: "Server-side history is not enabled." });
  }

  const found = await inspectionByRef(req.params.ref);
  if (!found) {
    // One message for "malformed reference" and "no such inspection". A
    // caller probing for valid references learns nothing from the difference.
    return res.status(404).json({ error: "No such inspection." });
  }

  res.json({ ref: found.ref, ...found.report });
}
