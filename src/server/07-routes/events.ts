
import type { Request, Response } from "express";
import { eventLog } from "../02-observability/siem.js";
import { hasDatabase } from "../02-data/pool.js";
import { recentGuardEvents } from "../02-data/guard-event.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike, blockedCount } from "../03-security/reputation.js";
import { timingSafeCompare } from "../03-security/compare.js";
import { circuitState } from "../03-security/circuit.js";

const DEFAULT_LIMIT = 200;
const MAX_LIMIT = 1000;

export async function eventsRoute(req: Request, res: Response) {
  const passphrase = req.headers["x-sentinel-passphrase"] as string | undefined;
  const expected = process.env.SIEM_PASSPHRASE;

  if (!expected || !passphrase)
    return res.status(401).json({ error: "Unauthorized." });

  if (!timingSafeCompare(expected, passphrase)) {
    strike(getIP(req), "SIEM unauthorized attempt", getRid(req));
    return res.status(401).json({ error: "Unauthorized." });
  }

  const severity = req.query.severity as string | undefined;
  const limit = Math.min(
    parseInt((req.query.limit as string) ?? String(DEFAULT_LIMIT)),
    MAX_LIMIT,
  );

  
  
  
  
  
  
  
  
  
  
  let events;
  let total: number;
  let source: "database" | "memory";

  if (hasDatabase()) {
    try {
      events = await recentGuardEvents(limit, severity?.toUpperCase());
      total = events.length;
      source = "database";
    } catch (err) {
      console.error(
        "[events] database read failed, falling back to the local buffer:",
        err instanceof Error ? err.message : err,
      );
      events = fromRingBuffer(severity, limit);
      total = eventLog.length;
      source = "memory";
    }
  } else {
    events = fromRingBuffer(severity, limit);
    total = eventLog.length;
    source = "memory";
  }

  res.json({
    total,
    returned: events.length,
    source,
    circuitState: circuitState(),
    blockedIPs: await blockedCount(),
    events,
  });
}


function fromRingBuffer(severity: string | undefined, limit: number) {
  return severity
    ? eventLog.filter((e) => e.severity === severity.toUpperCase()).slice(-limit)
    : eventLog.slice(-limit);
}
