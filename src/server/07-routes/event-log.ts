
/**
 * ===========================================================================
 *  INGESTED EVENT LOG - READ PATH (7.16)
 * ===========================================================================
 *
 *  Events have flowed in through the syslog receiver and POST /api/events
 *  since migration 210. Nothing before this file could read any of them back
 *  - not a dashboard, not an API. This closes that gap: operator-only (raw
 *  ingested logs can carry more of an organisation's internal detail than a
 *  single audit's findings do), filtered along exactly the axes migration
 *  210's indexes were built for.
 *
 *  EDIT THIS FILE WHEN
 *    - a new filter earns its own query param - check it has an index in
 *      210_event.sql first, or it will be a sequential scan at scale.
 */
import type { Request, Response } from "express";
import { EVENT_CLASSES, queryEvents, eventByRef, type EventClass } from "../03-ingest/event.js";

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

function readLimit(raw: unknown): number {
  const n = Number.parseInt(String(raw ?? ""), 10);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_LIMIT;
  return Math.min(n, MAX_LIMIT);
}

function readOffset(raw: unknown): number {
  const n = Number.parseInt(String(raw ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function readClass(raw: unknown): EventClass | undefined {
  return typeof raw === "string" && EVENT_CLASSES.includes(raw as EventClass)
    ? (raw as EventClass)
    : undefined;
}

export async function eventLogRoute(req: Request, res: Response) {
  const limit = readLimit(req.query.limit);
  const offset = readOffset(req.query.offset);
  const eventClass = readClass(req.query.class);
  const actor = typeof req.query.actor === "string" ? req.query.actor : undefined;
  const srcIp = typeof req.query.srcIp === "string" ? req.query.srcIp : undefined;
  const q = typeof req.query.q === "string" && req.query.q.trim() ? req.query.q.trim() : undefined;

  if (q && q.length > 200) {
    return res.status(400).json({ error: "Search text is too long." });
  }

  const page = await queryEvents({ limit, offset, eventClass, actor, srcIp, q });

  res.json({
    ...page,
    limit,
    offset,
    classes: EVENT_CLASSES,
    hasMore: offset + page.items.length < page.total,
    nextOffset: offset + page.items.length,
  });
}

export async function eventLogItemRoute(req: Request, res: Response) {
  const found = await eventByRef(req.params.ref);
  if (!found) return res.status(404).json({ error: "No such event." });
  res.json(found);
}
