/**
 * ===========================================================================
 *  2.1  SIEM - the structured security event log
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Records every security-relevant thing that happens as a structured JSON
 *    record: severity, event name, IP, request id, and free-form details.
 *
 *  WHY STRUCTURED AND NOT PROSE
 *    "Blocked 1.2.3.4 for too many requests" is readable but not searchable.
 *    A record with named fields can be filtered, counted, and alerted on.
 *    SIEM stands for Security Information and Event Management - the category
 *    of tool that consumes exactly this shape.
 *
 *  USED BY
 *    Nearly every module. This is the one dependency that points everywhere,
 *    which is why it sits alone in its own layer and imports nothing.
 *
 *  SCALE (5k users)
 *    An in-memory ring buffer is a single-instance debug aid, not an audit
 *    trail - it is lost on restart and invisible to other instances. Ship to a
 *    real sink (Loki, CloudWatch, Datadog) and keep this only as a local tail.
 *
 *  EDIT THIS FILE WHEN
 *    - you want events sent somewhere other than stdout
 *    - MAX_LOG needs raising (memory cost is roughly 1 KB per event)
 */

export type Severity = "INFO" | "WARN" | "HIGH" | "CRITICAL";

export interface SecurityEvent {
  ts: string;
  severity: Severity;
  event: string;
  ip: string;
  rid: string;
  details?: Record<string, unknown>;
}

export const MAX_LOG = 5_000;

/** The ring buffer. Exported read-only for the dashboard route (7.6). */
export const eventLog: SecurityEvent[] = [];

const ICONS: Record<Severity, string> = {
  CRITICAL: "[CRIT]",
  HIGH: "[HIGH]",
  WARN: "[WARN]",
  INFO: "[INFO]",
};

/**
 * Record one security event.
 *
 * Runs in O(1): a push, and a shift only once the buffer is full.
 */
export function siem(
  severity: Severity,
  event: string,
  ip: string,
  rid: string,
  details?: Record<string, unknown>,
) {
  const entry: SecurityEvent = {
    ts: new Date().toISOString(),
    severity,
    event,
    ip,
    rid,
    details,
  };
  if (eventLog.length >= MAX_LOG) eventLog.shift();
  eventLog.push(entry);
  console.log(`${ICONS[severity]} [SIEM] ${JSON.stringify(entry)}`);
}
