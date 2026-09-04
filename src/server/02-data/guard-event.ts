/**
 * ===========================================================================
 *  2.4  THE GUARD EVENT SINK - security events, made durable
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Writes every security event to the guard_event table (migration 080), so
 *    the audit trail survives a restart and is shared by every instance
 *    rather than living in one process's memory.
 *
 *  WHY IT IMPORTS ONLY A TYPE FROM 02-observability
 *    `import type` is erased at compile time. It creates no runtime edge, so
 *    the two layer-2 directories still do not depend on each other at run
 *    time and the layering rule holds exactly as written.
 *
 *    08-app is what connects them, by calling registerSink(guardEventSink).
 *    Composing the pieces is the top layer's job; neither piece knows about
 *    the other.
 *
 *  WHY EVERY FAILURE HERE IS SWALLOWED
 *    A logging failure must never become a request failure. If the database
 *    is unreachable, events still reach the console and the ring buffer - the
 *    trail degrades rather than the service.
 *
 *    That is a deliberate trade with a real cost: events written while the
 *    database was down are lost, not queued. For a capstone that is the right
 *    call; a system with a compliance obligation would spool them to disk and
 *    replay. Naming the limitation is the point of writing it down.
 *
 *  EDIT THIS FILE WHEN
 *    - the guard_event columns change
 *    - events should be batched rather than written one at a time
 */
import type { SecurityEvent } from "../02-observability/siem.js";
import { hasDatabase, query } from "./pool.js";

/**
 * PostgreSQL's inet type rejects anything that is not an address, and a
 * request can legitimately arrive without one - a unix socket, a test, a
 * proxy that stripped the header.
 *
 * Returning null for those is correct: the column is nullable precisely
 * because "no address" is a real state. Passing through a placeholder string
 * would either throw on insert or, worse, record a fake address that someone
 * later investigates.
 */
function toInet(ip: string | undefined): string | null {
  if (!ip) return null;
  const trimmed = ip.trim();
  if (!trimmed || trimmed === "unknown") return null;
  // ::ffff:1.2.3.4 - IPv4 arriving over an IPv6 socket. inet accepts it.
  return trimmed;
}

/** The sink. Registered once, at startup, by 08-app. */
export function guardEventSink(event: SecurityEvent): void {
  if (!hasDatabase()) return;

  void query(
    `INSERT INTO guard_event
       (occurred_at, gravity, signal, origin_address, request_ref, detail)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      event.ts,
      event.severity,
      event.event,
      toInet(event.ip),
      event.rid || null,
      event.details ? JSON.stringify(event.details) : null,
    ],
  ).catch((err) => {
    // Console, not siem(). Calling siem() from inside a sink would recurse:
    // the failure logs an event, which calls the sink, which fails again.
    console.error(
      "[guard-event] could not record event:",
      err instanceof Error ? err.message : err,
    );
  });
}

/**
 * Recent events from the database, newest first.
 *
 * Used by the dashboard route (7.6) when a database is configured, so the
 * view is no longer limited to what this one process happens to remember.
 */
export async function recentGuardEvents(
  limit: number,
  gravity?: string,
): Promise<
  Array<{
    ts: string;
    severity: string;
    event: string;
    ip: string;
    rid: string;
    details?: Record<string, unknown>;
  }>
> {
  const rows = await query<{
    occurred_at: Date;
    gravity: string;
    signal: string;
    origin_address: string | null;
    request_ref: string | null;
    detail: Record<string, unknown> | null;
  }>(
    `SELECT occurred_at, gravity, signal, origin_address, request_ref, detail
       FROM guard_event
      WHERE ($2::text IS NULL OR gravity = $2)
      ORDER BY occurred_at DESC
      LIMIT $1`,
    [limit, gravity ?? null],
  );

  return rows.map((r) => ({
    ts: r.occurred_at.toISOString(),
    severity: r.gravity,
    event: r.signal,
    ip: r.origin_address ?? "unknown",
    rid: r.request_ref ?? "",
    details: r.detail ?? undefined,
  }));
}

/**
 * WHY THE FILTER IS `$2::text IS NULL OR gravity = $2` RATHER THAN TWO QUERIES
 *   One prepared statement handles both the filtered and unfiltered case, so
 *   there is one query to read, one to maintain, and no chance of the two
 *   drifting apart. The explicit ::text cast is required because PostgreSQL
 *   cannot infer the type of a parameter that only ever appears next to NULL.
 *
 *   It is still a PARAMETER, not string concatenation. A severity filter
 *   arriving from a query string is exactly the shape of input that becomes
 *   an injection when interpolated - and shipping that in a security auditing
 *   tool would be a hard thing to explain.
 */
