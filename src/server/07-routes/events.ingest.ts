/**
 * ===========================================================================
 *  7.12  POST /api/events - the log ingestion endpoint
 * ===========================================================================
 *
 *  THE DOOR A SIEM IS BUILT AROUND
 *    Everything else in a SIEM - correlation, search, response - operates on
 *    events that arrived here. docs/SIEM-ESCALATION.md Part 4 makes this the
 *    first phase for that reason: build the endpoint, define the schema, get
 *    data flowing, and the rest has something to work on.
 *
 *  WHO MAY CALL IT
 *    A service token carrying events:ingest (migration 220), OR an
 *    authenticated operator. NOT anonymous demo traffic and NOT a plain
 *    signed-in visitor - a stranger who could write events could bury a real
 *    incident under noise, which is a denial-of-truth attack on the analyst.
 *    requireScopeOrSession enforces exactly this: a token needs the scope, a
 *    session must be an operator, and PUBLIC_DEMO never widens it because the
 *    scope is not one demo mode grants.
 *
 *  ACCEPTS A BATCH, ALWAYS
 *    A shipper batches. The body is { events: [...] } even for one event, so
 *    there is one shape to reason about. Per-event validation means three bad
 *    lines in a batch of a hundred cost three lines, not the batch (3.20).
 *
 *  THE RESPONSE TELLS THE SHIPPER WHAT TO FIX
 *    accepted count, and every rejection with its index and reason. A shipper
 *    or a person can read that and correct the parser, rather than guessing
 *    why events vanished. Silent loss is the one outcome a log pipeline must
 *    never have.
 *
 *  EDIT THIS FILE WHEN
 *    - the ingest request or response shape changes
 */
import type { Request, Response } from "express";
import { getIP, getRid } from "../04-http/request.js";
import { siem } from "../02-observability/siem.js";
import { hasDatabase } from "../02-data/pool.js";
import { ingestEvents } from "../03-ingest/event.js";

/** A batch larger than this is refused whole: it is almost always a mistake,
 *  and it protects the one-transaction insert from unbounded work. A shipper
 *  that has more than this splits it, which every real shipper already does. */
const MAX_BATCH = 1000;

export async function eventsIngestRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  if (!hasDatabase())
    return res.status(503).json({
      error:
        "Event ingestion needs a database. Events are PostgreSQL rows; set " +
        "DATABASE_URL and run npm run migrate.",
    });

  const body = req.body ?? {};
  const events = body.events;

  if (!Array.isArray(events))
    return res.status(400).json({
      error: "Send { events: [...] }, an array of event objects, even for one.",
    });

  if (events.length === 0)
    return res.status(400).json({ error: "The events array is empty." });

  if (events.length > MAX_BATCH)
    return res.status(413).json({
      error: `Batch of ${events.length} exceeds the ${MAX_BATCH}-event limit. Split it.`,
    });

  let result;
  try {
    result = await ingestEvents(events);
  } catch (err: any) {
    siem("HIGH", "EVENT_INGEST_FAILED", ip, rid, {
      count: events.length,
      error: err?.message ?? String(err),
    });
    return res.status(500).json({ error: "Failed to store events." });
  }

  // A batch that was entirely rejected is worth a security note: it usually
  // means a misconfigured or hostile shipper, and a flood of them is a signal
  // 3.1 already reacts to through the rate limiter.
  if (result.accepted === 0)
    siem("WARN", "EVENT_INGEST_ALL_REJECTED", ip, rid, {
      count: events.length,
      firstReason: result.rejected[0]?.reason,
    });

  // 207 when some were accepted and some rejected: the batch partly
  // succeeded, and the shipper must see both halves. 200 when all landed.
  const status = result.rejected.length === 0 ? 200 : 207;

  res.status(status).json({
    accepted: result.accepted,
    rejected: result.rejected,
    refs: result.refs,
  });
}
