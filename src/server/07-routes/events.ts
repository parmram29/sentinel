/**
 * ===========================================================================
 *  7.6  GET /api/security/events - the SIEM dashboard feed
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Returns recent security events, optionally filtered by severity.
 *
 *  THE BUG THAT WAS HERE (BLOCK severity)
 *    The passphrase used to be read from VITE_DEV_PASSPHRASE. Vite inlines
 *    every VITE_* variable into the public client bundle, so the "secret"
 *    guarding the security dashboard was published to anyone who opened the
 *    site and viewed source.
 *
 *    SIEM_PASSPHRASE is server-only and must stay that way. "We require a
 *    password" and "the password is secret" are different claims.
 *
 *  WHY timingSafeCompare
 *    Comparing with === would leak the passphrase one character at a time
 *    through response timing. See 3.4.
 */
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

  // With a database, read the durable trail. Without one, fall back to this
  // process's ring buffer - which is all there was before, and is still a
  // useful local tail.
  //
  // The two sources differ in a way worth knowing about: the ring buffer
  // holds only what THIS process has seen since it started, while the table
  // holds everything every instance has ever recorded. A dashboard that
  // silently switched between them without saying so would make an operator
  // draw the wrong conclusion from a suddenly shorter list, so the response
  // names its source.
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

/** The pre-database path, kept because it is the fallback when there is none. */
function fromRingBuffer(severity: string | undefined, limit: number) {
  return severity
    ? eventLog.filter((e) => e.severity === severity.toUpperCase()).slice(-limit)
    : eventLog.slice(-limit);
}
