/**
 * ===========================================================================
 *  3.20  EVENT INGESTION - a raw log line becomes a canonical row
 * ===========================================================================
 *
 *  WHERE THIS SITS
 *    This is the bridge the escalation review (docs/SIEM-ESCALATION.md) called
 *    the single most important step: without events flowing in continuously,
 *    nothing else in a SIEM is possible. The audit pipeline answers "is this
 *    code safe"; this answers "what is happening", one event at a time, from
 *    any source.
 *
 *  WHAT NORMALISATION MEANS, AND WHY IT IS THE HARD PART
 *    Fifty sources have fifty shapes. The value of a SIEM is asking one
 *    question across all of them, which is only possible if they are first
 *    reshaped into one row. A parser's whole job is to say, for a given
 *    source, which of its fields is the actor, which is the target, when it
 *    happened, and how it turned out - and to keep everything else verbatim
 *    in `raw` so nothing is lost and a better parser can backfill later.
 *
 *    The canonical shape is OCSF's (migration 210), not one invented here.
 *
 *  VALIDATION IS FAIL-CLOSED PER EVENT, NOT PER BATCH
 *    A shipper sends a hundred events and three are malformed. Rejecting the
 *    batch loses the ninety-seven good ones; accepting the three unshaped
 *    poisons every query that assumes the schema. So each event is validated
 *    on its own: the good ones are stored, the bad ones are counted and
 *    reported back with the reason, and the caller learns exactly what to
 *    fix. That is the same "a check that did not run is not a check that
 *    passed" discipline the rest of the codebase follows - here it is "an
 *    event that did not parse is not an event that was clean".
 *
 *  EDIT THIS FILE WHEN
 *    - a new source parser is added (a function raw -> CanonicalEvent)
 *    - the canonical shape changes (that is migration 210 first, then here)
 */
import type { PoolClient } from "pg";
import { hasDatabase, transaction } from "../02-data/pool.js";

/** The OCSF classes migration 210 accepts. Kept in step with ck_event_class. */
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

/**
 * One event, already normalised, ready to store.
 *
 * The five-step severity is the same scale weakness ranks on (0 CRITICAL to
 * 4 INFO), so an event and a finding can share one ordering. It defaults to
 * INFO because most log lines are not incidents, and a source that means
 * something worse has to say so.
 */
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
  /** public_refs of stored events, in order, for a caller that wants them. */
  refs: string[];
}

/** An IPv4/IPv6 shape check good enough to keep junk out of an inet column. */
function looksLikeIp(value: string): boolean {
  // inet in Postgres is strict; a bad value would abort the insert. This is
  // the cheap pre-check so one malformed address rejects its own event
  // rather than the transaction.
  return (
    /^(\d{1,3}\.){3}\d{1,3}$/.test(value) ||
    /^[0-9a-fA-F:]+$/.test(value)
  );
}

/**
 * The result of checking one event: either a value or a reason it was refused.
 *
 * A single interface with two optional fields rather than a discriminated
 * union, because this project compiles without strictNullChecks (see
 * tsconfig) and a `{ok:true}|{ok:false}` union does not narrow on the `ok`
 * discriminant without it. `ok` still says which field is populated; the type
 * simply does not prove it for you here. `value` is present exactly when `ok`.
 */
export interface ValidatedEvent {
  ok: boolean;
  value?: CanonicalEvent;
  reason?: string;
}

/**
 * Check one event and turn it into canonical values, or say why not.
 *
 * Pure and synchronous on purpose: validation must not touch the network or
 * the clock in a way a test cannot control, and a batch of a thousand should
 * not open a thousand async boundaries.
 */
export function validateEvent(e: unknown): ValidatedEvent {
  if (!e || typeof e !== "object") return { ok: false, reason: "not an object" };
  const ev = e as Record<string, unknown>;

  const occurredAt = ev.occurredAt ?? ev.occurred_at;
  if (typeof occurredAt !== "string" || Number.isNaN(Date.parse(occurredAt)))
    return { ok: false, reason: "occurredAt is missing or not a valid timestamp" };

  // THE VALIDATOR MUST REFUSE EVERYTHING THE DATABASE REFUSES, or the
  // per-event promise is a lie. ck_event_not_future (migration 210) aborts
  // the whole insert transaction on a single future timestamp, which would
  // take every good event in the batch down with the one bad one. Found by
  // running a mixed batch against a real database: the constraint fired
  // inside the transaction instead of the event rejecting itself here. Ten
  // minutes of tolerance matches the constraint's own clock-skew allowance.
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

/**
 * Store a batch. Good events land, bad events are reported, one transaction.
 *
 * WHY ONE TRANSACTION FOR THE GOOD ONES
 *   A shipper retries a failed batch. If half committed and half did not, the
 *   retry duplicates the half that did. Committing the accepted events
 *   together means a batch either lands or does not, so a retry is safe: it
 *   either all happened or none did. The rejected ones never enter, so they
 *   are not part of that question.
 */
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
