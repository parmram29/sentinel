/**
 * ===========================================================================
 *  7.14  GET /api/detections - the alerts correlated from ingested events
 * ===========================================================================
 *
 *  WHAT IT RETURNS
 *    The detections (3.26) fired by the rule set over a recent window of
 *    events: brute force, scanning, direct root login. Each carries its MITRE
 *    ATT&CK technique, the entity it concerns (a source IP, an account), a
 *    count, a time span, and sample event refs to pivot into.
 *
 *  WHO MAY CALL IT
 *    A read scope (audit:read) or an authenticated operator - the same gate as
 *    history and search. Detections summarise who attacked whom, so they are
 *    not anonymous-visible, but they are a READ, so a read token suffices; the
 *    write path (events:ingest) is separate.
 *
 *  EDIT THIS FILE WHEN
 *    - the detections query shape or its window controls change.
 */
import type { Request, Response } from "express";
import { getIP, getRid } from "../04-http/request.js";
import { siem } from "../02-observability/siem.js";
import { hasDatabase } from "../02-data/pool.js";
import { detectFromDatabase } from "../03-ingest/detect.js";

/** A day by default; clamped so a caller cannot ask for an unbounded scan. */
const DEFAULT_WINDOW_MIN = 1440;
const MAX_WINDOW_MIN = 43_200; // 30 days

export async function detectionsRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  if (!hasDatabase())
    return res.status(503).json({
      error:
        "Detections run over stored events, which need a database. Set " +
        "DATABASE_URL and run npm run migrate.",
    });

  const raw = Number(req.query.sinceMinutes);
  const sinceMinutes = Number.isFinite(raw)
    ? Math.min(Math.max(Math.trunc(raw), 1), MAX_WINDOW_MIN)
    : DEFAULT_WINDOW_MIN;

  try {
    const result = await detectFromDatabase(sinceMinutes);
    return res.json(result);
  } catch (err: any) {
    siem("HIGH", "DETECTIONS_FAILED", ip, rid, { error: err?.message ?? String(err) });
    return res.status(500).json({ error: "Failed to run detections." });
  }
}
