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
 *  THE SCALE NOTE THIS FILE USED TO CARRY, NOW ACTED ON
 *    "An in-memory ring buffer is a single-instance debug aid, not an audit
 *     trail - it is lost on restart and invisible to other instances. Ship to
 *     a real sink and keep this only as a local tail."
 *
 *    That is exactly what happens now. The ring buffer and the console output
 *    remain, as the local tail; a registered SINK durably records every event
 *    in the guard_event table (migration 080).
 *
 *  WHY A REGISTERED SINK AND NOT A DIRECT DATABASE CALL
 *    This file would have to import 02-data to write to PostgreSQL, and
 *    02-data is a SIBLING layer, not a lower one. Two directories may share a
 *    layer number only while neither imports the other; the moment this file
 *    imported the pool, the rule that keeps this tree acyclic would be a rule
 *    with an exception in it.
 *
 *    So the dependency is inverted. This file knows nothing about databases:
 *    it offers registerSink() and calls whatever it is given. 08-app wires the
 *    PostgreSQL sink at startup, because composing the application is exactly
 *    what the top layer is for.
 *
 *    The payoff beyond tidiness: this module still has ZERO dependencies, so
 *    it can be tested without a database, and a second sink - a file, a
 *    hosted log service - is an addition rather than an edit.
 *
 *  WHY siem() IS STILL SYNCHRONOUS
 *    It is called from dozens of places, several of them synchronous, and
 *    recording an event must never make a caller wait or fail. Sinks are
 *    invoked fire-and-forget: a sink that throws is reported and dropped, and
 *    the request continues. Losing a log line is bad; failing a security
 *    check because logging was slow is worse.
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

/**
 * A destination for events, beyond the console and the ring buffer.
 *
 * Returns a promise that is never awaited by the caller of siem(). A sink is
 * responsible for its own failures and must not throw synchronously.
 */
export type EventSink = (event: SecurityEvent) => void | Promise<void>;

const sinks: EventSink[] = [];

/** Add a destination. Called once at startup by 08-app. */
export function registerSink(sink: EventSink): void {
  sinks.push(sink);
}

/** Remove every sink. For tests, so one test's sink cannot leak into another. */
export function clearSinks(): void {
  sinks.length = 0;
}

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

  // Fire-and-forget, deliberately. A slow or broken sink must not delay a
  // request or turn a logged event into a failed one. The catch is not
  // optional politeness: an unhandled rejection crashes the process in modern
  // Node, so a database blip would take the server down through the LOGGER.
  for (const sink of sinks) {
    try {
      void Promise.resolve(sink(entry)).catch((err) => {
        console.error("[SIEM] sink failed:", err instanceof Error ? err.message : err);
      });
    } catch (err) {
      console.error("[SIEM] sink threw:", err instanceof Error ? err.message : err);
    }
  }
}
