
import type { PoolClient } from "pg";
import { hasDatabase, query, transaction } from "../02-data/pool.js";
import { runCorrelationPass } from "./correlate.js";


export const EVENT_CLASSES = [
  "authentication",
  "network",
  "process",
  "file",
  "account",
  "audit",
  "application",
] as const;
export type EventClass = (typeof EVENT_CLASSES)[number];


export interface CanonicalEvent {
  occurredAt: string;
  sourceType: string;
  sourceName: string;
  class: EventClass;
  activity: string;
  actor?: string | null;
  target?: string | null;
  srcIp?: string | null;
  dstIp?: string | null;
  outcome?: string | null;
  severity?: number;
  message?: string | null;
  raw?: Record<string, unknown>;
}

export interface RejectedEvent {
  index: number;
  reason: string;
}

export interface IngestResult {
  accepted: number;
  rejected: RejectedEvent[];
  
  refs: string[];
}


function looksLikeIp(value: string): boolean {
  
  
  
  return (
    /^(\d{1,3}\.){3}\d{1,3}$/.test(value) ||
    /^[0-9a-fA-F:]+$/.test(value)
  );
}


export interface ValidatedEvent {
  ok: boolean;
  value?: CanonicalEvent;
  reason?: string;
}


export function validateEvent(e: unknown): ValidatedEvent {
  if (!e || typeof e !== "object") return { ok: false, reason: "not an object" };
  const ev = e as Record<string, unknown>;

  const occurredAt = ev.occurredAt ?? ev.occurred_at;
  if (typeof occurredAt !== "string" || Number.isNaN(Date.parse(occurredAt)))
    return { ok: false, reason: "occurredAt is missing or not a valid timestamp" };

  
  
  
  
  
  
  
  if (Date.parse(occurredAt) > Date.now() + 10 * 60_000)
    return {
      ok: false,
      reason: "occurredAt is in the future - check the source's clock",
    };

  const cls = ev.class;
  if (typeof cls !== "string" || !EVENT_CLASSES.includes(cls as EventClass))
    return {
      ok: false,
      reason: `class must be one of: ${EVENT_CLASSES.join(", ")}`,
    };

  const sourceType = ev.sourceType ?? ev.source_type;
  const sourceName = ev.sourceName ?? ev.source_name;
  if (typeof sourceType !== "string" || !sourceType.trim())
    return { ok: false, reason: "sourceType is required" };
  if (typeof sourceName !== "string" || !sourceName.trim())
    return { ok: false, reason: "sourceName is required" };

  const activity = ev.activity;
  if (typeof activity !== "string" || !activity.trim())
    return { ok: false, reason: "activity is required" };

  const severity = ev.severity;
  if (severity !== undefined) {
    if (typeof severity !== "number" || !Number.isInteger(severity) || severity < 0 || severity > 4)
      return { ok: false, reason: "severity must be an integer 0..4" };
  }

  for (const [key, val] of [
    ["srcIp", ev.srcIp ?? ev.src_ip],
    ["dstIp", ev.dstIp ?? ev.dst_ip],
  ] as const) {
    if (val !== undefined && val !== null) {
      if (typeof val !== "string" || !looksLikeIp(val))
        return { ok: false, reason: `${key} is not a valid IP address` };
    }
  }

  const str = (v: unknown): string | null =>
    typeof v === "string" && v.trim() ? v : null;

  return {
    ok: true,
    value: {
      occurredAt,
      sourceType,
      sourceName,
      class: cls as EventClass,
      activity,
      actor: str(ev.actor),
      target: str(ev.target),
      srcIp: str(ev.srcIp ?? ev.src_ip),
      dstIp: str(ev.dstIp ?? ev.dst_ip),
      outcome: str(ev.outcome),
      severity: typeof severity === "number" ? severity : 4,
      message: str(ev.message),
      raw:
        ev.raw && typeof ev.raw === "object"
          ? (ev.raw as Record<string, unknown>)
          : {},
    },
  };
}


export async function ingestEvents(
  events: unknown[],
  tenantId: number | null = null,
): Promise<IngestResult> {
  const accepted: CanonicalEvent[] = [];
  const rejected: RejectedEvent[] = [];

  for (let index = 0; index < events.length; index++) {
    const checked = validateEvent(events[index]);
    if (!checked.ok) {
      rejected.push({ index, reason: checked.reason ?? "invalid event" });
      continue;
    }
    accepted.push(checked.value as CanonicalEvent);
  }

  if (!hasDatabase() || accepted.length === 0)
    return { accepted: 0, rejected, refs: [] };

  const refs = await transaction(async (client: PoolClient) => {
    const out: string[] = [];
    for (const ev of accepted) {
      const row = await client.query<{ public_ref: string }>(
        `INSERT INTO event
           (tenant_id, occurred_at, source_type, source_name, class, activity,
            actor, target, src_ip, dst_ip, outcome, severity, message, raw)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb)
         RETURNING public_ref`,
        [
          tenantId,
          ev.occurredAt,
          ev.sourceType,
          ev.sourceName,
          ev.class,
          ev.activity,
          ev.actor ?? null,
          ev.target ?? null,
          ev.srcIp ?? null,
          ev.dstIp ?? null,
          ev.outcome ?? null,
          ev.severity ?? 4,
          ev.message ?? null,
          JSON.stringify(ev.raw ?? {}),
        ],
      );
      out.push(row.rows[0].public_ref);
    }
    return out;
  });

  // Fire-and-forget, deliberately: correlation is detection running on top
  // of storage that already succeeded, not a condition of it. Awaiting it
  // here would let a slow correlation query (or a bug in one) make
  // ingestion itself time out. A rule that never gets to run is a missed
  // alert; a syslog sender backpressured by a slow collector is dropped
  // events, which is worse.
  void runCorrelationPass(accepted).catch((err) => {
    console.error(
      "[correlate] pass failed, ingestion itself still succeeded:",
      err instanceof Error ? err.message : err,
    );
  });

  return { accepted: accepted.length, rejected, refs };
}


// ===========================================================================
//  THE READ PATH (7.16) - the half of Phase 1 that ingestion alone isn't
// ===========================================================================
//
//  Events have been flowing in through ingestEvents (syslog receiver,
//  POST /api/events) since migration 210, with no way to see any of them
//  again - not a dashboard, not an API, nothing. This is that path. Every
//  filter below exists because migration 210 built an index for it
//  (ix_event_time, ix_event_class_time, ix_event_src_ip, ix_event_actor,
//  ix_event_message_search) - there is no filter here the table cannot
//  already serve cheaply.

export interface EventQuery {
  limit: number;
  offset: number;
  tenantId?: number | null;
  eventClass?: EventClass;
  actor?: string;
  srcIp?: string;
  q?: string;
}

export interface EventRow {
  ref: string;
  occurredAt: string;
  receivedAt: string;
  sourceType: string;
  sourceName: string;
  class: string;
  activity: string;
  actor: string | null;
  target: string | null;
  srcIp: string | null;
  dstIp: string | null;
  outcome: string | null;
  severity: number;
  message: string | null;
}

function rowToEvent(r: {
  public_ref: string;
  occurred_at: Date;
  received_at: Date;
  source_type: string;
  source_name: string;
  class: string;
  activity: string;
  actor: string | null;
  target: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  outcome: string | null;
  severity: number;
  message: string | null;
}): EventRow {
  return {
    ref: r.public_ref,
    occurredAt: r.occurred_at.toISOString(),
    receivedAt: r.received_at.toISOString(),
    sourceType: r.source_type,
    sourceName: r.source_name,
    class: r.class,
    activity: r.activity,
    actor: r.actor,
    target: r.target,
    srcIp: r.src_ip,
    dstIp: r.dst_ip,
    outcome: r.outcome,
    severity: r.severity,
    message: r.message,
  };
}


export async function queryEvents(
  opts: EventQuery,
): Promise<{ total: number; items: EventRow[] }> {
  if (!hasDatabase()) return { total: 0, items: [] };

  const params = [
    opts.tenantId ?? null,
    opts.eventClass ?? null,
    opts.actor ?? null,
    opts.srcIp ?? null,
    opts.q ?? null,
  ];

  const where = `
     WHERE ($1::bigint IS NULL OR tenant_id = $1)
       AND ($2::text   IS NULL OR class = $2)
       AND ($3::text   IS NULL OR actor = $3)
       AND ($4::inet   IS NULL OR src_ip = $4)
       AND ($5::text   IS NULL OR message_search @@ websearch_to_tsquery('english', $5))`;

  const totalRows = await query<{ n: string }>(
    `SELECT count(*)::text AS n FROM event ${where}`,
    params,
  );

  // host(src_ip), not src_ip::text: casting inet straight to text keeps a
  // "/32" suffix on every address ("203.0.113.7/32"), which 03-ingest/
  // correlate.ts hit directly while wiring the same column to the
  // detect.ts rule engine. host() strips the mask back to a plain address.
  const rows = await query<{
    public_ref: string;
    occurred_at: Date;
    received_at: Date;
    source_type: string;
    source_name: string;
    class: string;
    activity: string;
    actor: string | null;
    target: string | null;
    src_ip: string | null;
    dst_ip: string | null;
    outcome: string | null;
    severity: number;
    message: string | null;
  }>(
    `SELECT public_ref, occurred_at, received_at, source_type, source_name,
            class, activity, actor, target, host(src_ip) AS src_ip, host(dst_ip) AS dst_ip,
            outcome, severity, message
       FROM event
       ${where}
      ORDER BY occurred_at DESC
      LIMIT $6 OFFSET $7`,
    [...params, opts.limit, opts.offset],
  );

  return {
    total: Number(totalRows[0]?.n ?? 0),
    items: rows.map(rowToEvent),
  };
}


export async function eventByRef(
  ref: string,
): Promise<(EventRow & { raw: Record<string, unknown> }) | null> {
  if (!hasDatabase()) return null;
  if (!/^[0-9a-f-]{36}$/i.test(ref)) return null;

  const rows = await query<{
    public_ref: string;
    occurred_at: Date;
    received_at: Date;
    source_type: string;
    source_name: string;
    class: string;
    activity: string;
    actor: string | null;
    target: string | null;
    src_ip: string | null;
    dst_ip: string | null;
    outcome: string | null;
    severity: number;
    message: string | null;
    raw: Record<string, unknown>;
  }>(
    `SELECT public_ref, occurred_at, received_at, source_type, source_name,
            class, activity, actor, target, host(src_ip) AS src_ip, host(dst_ip) AS dst_ip,
            outcome, severity, message, raw
       FROM event
      WHERE public_ref = $1`,
    [ref],
  );
  if (rows.length === 0) return null;

  return { ...rowToEvent(rows[0]), raw: rows[0].raw ?? {} };
}
