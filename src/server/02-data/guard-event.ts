
import type { SecurityEvent } from "../02-observability/siem.js";
import { hasDatabase, query } from "./pool.js";


function toInet(ip: string | undefined): string | null {
  if (!ip) return null;
  const trimmed = ip.trim();
  if (!trimmed || trimmed === "unknown") return null;
  
  return trimmed;
}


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
    
    
    console.error(
      "[guard-event] could not record event:",
      err instanceof Error ? err.message : err,
    );
  });
}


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


