
/**
 * ===========================================================================
 *  CORRELATION RULES (7.17) - turning a visible pattern into a fired alert
 * ===========================================================================
 *
 *  WHAT THIS ANSWERS
 *    7.16 gave an operator a filterable view of the event stream - a human
 *    staring at it could notice five failed logins from one address and
 *    draw the conclusion themselves. A SIEM's job is to draw that
 *    conclusion without a human staring at the stream continuously. This is
 *    the first rule that does, matching docs/SIEM-ESCALATION.md Domain 2's
 *    own example almost verbatim: "Event A followed by Event B within time
 *    window T triggers detection."
 *
 *  WHY THIS RUNS INSIDE ingestEvents, NOT ON A TIMER
 *    A poll loop checks the whole table every N seconds whether anything
 *    changed or not. This runs once, right after a batch that could
 *    possibly matter is actually stored - real-time by construction, and
 *    nothing to schedule, miss, or leave running after a test forgets to
 *    clear an interval.
 *
 *  WHY THE DEDUPE CHECK IS AGAINST guard_event, NOT A NEW TABLE
 *    A correlation hit IS a security event - the same kind of thing 080
 *    already models, with the same durability requirement (080's own
 *    comment: a security log must outlive the account it describes). Writing
 *    straight into guard_event means it is already visible everywhere
 *    guard_event is - the admin overview's "Recent security events" card -
 *    with no new UI.
 *    The alternative, a dedicated alert table, buys a cleaner shape at the
 *    cost of a second read path and a second place to look; not worth it
 *    for two rules.
 *
 *  WHY DEDUPE AT ALL
 *    Without it, a sustained attack re-fires on every single event once the
 *    threshold is crossed - the sixth failed login alerts, so does the
 *    seventh, the eighth, every one after. One alert per entity per window
 *    is the signal; the rest is noise that trains an operator to ignore it.
 *
 *  EDIT THIS FILE WHEN
 *    - a third rule earns its place - keep it to patterns an index in
 *      210_event.sql already serves cheaply, same discipline 7.16 followed
 *    - the threshold or window needs tuning against real traffic, not
 *      guessed numbers
 */
import type { PoolClient } from "pg";
import { hasDatabase, query, transaction } from "../02-data/pool.js";
import type { Severity } from "../02-observability/siem.js";
import type { CanonicalEvent } from "./event.js";

export const BRUTE_FORCE_THRESHOLD = 5;
export const BRUTE_FORCE_WINDOW_MINUTES = 5;

// How long a fired alert suppresses a re-fire for the same entity. Wider
// than the detection window on purpose: the attack that triggered it is
// still ongoing for a while after the fifth failure, and that whole
// continuation should be the one alert already raised, not a second one.
export const DEDUPE_WINDOW_MINUTES = 15;

export interface CorrelationHit {
  rule: "BRUTE_FORCE_ACTOR" | "BRUTE_FORCE_SRC_IP" | "LOGIN_AFTER_BRUTE_FORCE";
  entityType: "actor" | "srcIp";
  entity: string;
  count: number;
}


async function failureCount(
  column: "actor" | "src_ip",
  value: string,
  windowMinutes: number,
): Promise<number> {
  const rows = await query<{ n: string }>(
    `SELECT count(*)::text AS n
       FROM event
      WHERE class = 'authentication'
        AND outcome = 'failure'
        AND ${column} = $1
        AND occurred_at >= now() - ($2 || ' minutes')::interval`,
    [value, windowMinutes],
  );
  return Number(rows[0]?.n ?? 0);
}


async function recentFailureStreak(
  srcIp: string,
  beforeIso: string,
  windowMinutes: number,
): Promise<number> {
  const rows = await query<{ n: string }>(
    `SELECT count(*)::text AS n
       FROM event
      WHERE class = 'authentication'
        AND outcome = 'failure'
        AND src_ip = $1::inet
        AND occurred_at <  $2
        AND occurred_at >= $2::timestamptz - ($3 || ' minutes')::interval`,
    [srcIp, beforeIso, windowMinutes],
  );
  return Number(rows[0]?.n ?? 0);
}


// LOGIN_AFTER_BRUTE_FORCE is CRITICAL rather than HIGH on purpose: the other
// two rules flag a pattern that LOOKS like an attack; this one flags that it
// APPEARS TO HAVE WORKED. That is a different severity, not a bigger count.
const RULE_SEVERITY: Record<CorrelationHit["rule"], Severity> = {
  BRUTE_FORCE_ACTOR: "HIGH",
  BRUTE_FORCE_SRC_IP: "HIGH",
  LOGIN_AFTER_BRUTE_FORCE: "CRITICAL",
};

// A plain "SELECT to check, then INSERT if clear" (what this was) leaves a
// window between the two statements: two correlation passes running close
// together - the automatic one inside ingestEvents and a manual one, or two
// ingest batches seconds apart - can both see "not fired yet" before either
// has committed, and both insert. This is not just a theoretical race: it
// reproduced on the very first real-database run of this file's own test,
// because ingestEvents's automatic pass and the test's explicit one landed
// close enough together to both pass the check.
//
// Folding the check into the INSERT as WHERE NOT EXISTS does not fix that by
// itself - it is still a snapshot read, so two concurrent statements can
// each see "not exists" before either commits. What actually closes the
// window is pg_advisory_xact_lock: the second call blocks until the first
// transaction commits (or rolls back), then re-runs its own NOT EXISTS
// check against the now-committed row and correctly finds it already
// there. It is transaction-scoped (the _xact_ variant), so it releases
// itself at COMMIT/ROLLBACK - nothing to remember to unlock, even if the
// INSERT below throws.
async function fire(
  rule: CorrelationHit["rule"],
  entityType: CorrelationHit["entityType"],
  entity: string,
  count: number,
  srcIpForContext: string | null,
): Promise<void> {
  const signal = `CORRELATION_${rule}`;
  const detail = { entityType, entity, count, windowMinutes: BRUTE_FORCE_WINDOW_MINUTES };

  const inserted = await transaction(async (client: PoolClient) => {
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`${signal}:${entity}`]);

    const result = await client.query<{ guard_event_id: string }>(
      `INSERT INTO guard_event (gravity, signal, origin_address, request_ref, detail)
       SELECT $1, $2, $3::inet, $4, $5::jsonb
        WHERE NOT EXISTS (
          SELECT 1 FROM guard_event
           WHERE signal = $2
             AND detail @> $6::jsonb
             AND occurred_at >= now() - ($7 || ' minutes')::interval
        )
       RETURNING guard_event_id`,
      [
        RULE_SEVERITY[rule],
        signal,
        srcIpForContext,
        `corr:${rule}`,
        JSON.stringify(detail),
        JSON.stringify({ entity }),
        DEDUPE_WINDOW_MINUTES,
      ],
    );
    return result.rows.length > 0;
  });

  // Not routed through siem(): that would dispatch to every registered
  // sink, including guardEventSink - which does its own unconditional
  // INSERT, recreating the exact duplicate the transaction above just
  // closed off. The admin overview and /api/events both read guard_event
  // straight from the database once one is configured (07-routes/admin.ts,
  // 07-routes/events.ts) - the only case runCorrelationPass ever reaches
  // this far, since it returns early without one - so siem()'s in-memory
  // ring buffer has no reader left to serve here.
  if (inserted) {
    console.log(`[correlate] fired ${signal} for ${entityType}=${entity} (count=${count})`);
  }
}


// Scoped to the authentication-class actors and addresses this batch
// actually touched, not a full-table scan - the batch is already in hand,
// and nothing outside it changed anything a rule here cares about.
export async function runCorrelationPass(accepted: CanonicalEvent[]): Promise<void> {
  if (!hasDatabase()) return;

  const failures = accepted.filter(
    (e) => e.class === "authentication" && e.outcome === "failure",
  );
  const successes = accepted.filter(
    (e) => e.class === "authentication" && e.outcome === "success",
  );

  const actors = new Set(failures.map((e) => e.actor).filter((v): v is string => Boolean(v)));
  const srcIps = new Set(failures.map((e) => e.srcIp).filter((v): v is string => Boolean(v)));

  for (const actor of actors) {
    const count = await failureCount("actor", actor, BRUTE_FORCE_WINDOW_MINUTES);
    if (count >= BRUTE_FORCE_THRESHOLD) {
      const srcIp = failures.find((e) => e.actor === actor)?.srcIp ?? null;
      await fire("BRUTE_FORCE_ACTOR", "actor", actor, count, srcIp);
    }
  }

  for (const srcIp of srcIps) {
    const count = await failureCount("src_ip", srcIp, BRUTE_FORCE_WINDOW_MINUTES);
    if (count >= BRUTE_FORCE_THRESHOLD) {
      await fire("BRUTE_FORCE_SRC_IP", "srcIp", srcIp, count, srcIp);
    }
  }

  // The highest-value signal a SOC actually acts on: did the attack work.
  // A success is checked against the failure streak from the SAME address
  // immediately before it, not the batch's own failures - the burst that
  // mattered may have ingested in an earlier call entirely.
  for (const success of successes) {
    if (!success.srcIp) continue;
    const streak = await recentFailureStreak(
      success.srcIp,
      success.occurredAt,
      BRUTE_FORCE_WINDOW_MINUTES,
    );
    if (streak >= BRUTE_FORCE_THRESHOLD) {
      await fire(
        "LOGIN_AFTER_BRUTE_FORCE",
        "srcIp",
        success.srcIp,
        streak,
        success.srcIp,
      );
    }
  }
}
