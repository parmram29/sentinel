
import type { PoolClient } from "pg";
import { hasDatabase, transaction } from "../02-data/pool.js";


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

  return { accepted: accepted.length, rejected, refs };
}
