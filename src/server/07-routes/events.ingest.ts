
import type { Request, Response } from "express";
import { getIP, getRid } from "../04-http/request.js";
import { siem } from "../02-observability/siem.js";
import { hasDatabase } from "../02-data/pool.js";
import { ingestEvents } from "../03-ingest/event.js";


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

  
  
  
  if (result.accepted === 0)
    siem("WARN", "EVENT_INGEST_ALL_REJECTED", ip, rid, {
      count: events.length,
      firstReason: result.rejected[0]?.reason,
    });

  
  
  const status = result.rejected.length === 0 ? 200 : 207;

  res.status(status).json({
    accepted: result.accepted,
    rejected: result.rejected,
    refs: result.refs,
  });
}
