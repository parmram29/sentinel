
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
 *  WHY THIS SHARES detect.ts's RULE TABLE INSTEAD OF HAVING ITS OWN
 *    This file originally had its own hand-written brute-force checks,
 *    built without knowing that 03-ingest/detect.ts already had a
 *    declarative rule engine covering the same ground (built earlier in
 *    the same project, on the other side of a context compaction) - same
 *    "5 failures in 5 minutes" pattern, already carrying a MITRE ATT&CK
 *    technique id, already tested and eval'd, just never wired to run
 *    automatically or to persist anywhere a human would see it.
 *
 *    Shipping both forever would mean two detectors permanently watching
 *    for the same attack with separately-maintained thresholds that can
 *    silently drift apart. So this file now imports RULES, matchesEvent
 *    and runDetections from detect.ts and calls them exactly as
 *    detectFromDatabase does - the live, automatic, persisted path and the
 *    on-demand GET /api/detections path now run the identical matching and
 *    counting logic. Add a rule once, in RULES, and both paths see it.
 *
 *  WHY LOGIN_AFTER_BRUTE_FORCE IS NOT IN THAT TABLE
 *    detect.ts's DetectionRule is "single" (one event fires) or
 *    "threshold" (N matching events in a window). LOGIN_AFTER_BRUTE_FORCE
 *    is neither - it is a threshold streak of one kind of event
 *    immediately followed by a single event of a DIFFERENT kind, from the
 *    same address. Forcing that into the two existing shapes just to avoid
 *    one bespoke function would be the wrong trade: a shape that does not
 *    fit forced into one that does not describe it. It gets its own check
 *    below, and its own ATT&CK tag (T1078, Valid Accounts - the other two
 *    rules flag a pattern that LOOKS like an attack; this one flags that
 *    it APPEARS TO HAVE WORKED, which is what makes it CRITICAL rather
 *    than HIGH).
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
 *    comment: a security log must outlive the account it describes).
 *    Writing straight into guard_event means it is already visible
 *    everywhere guard_event is - the admin overview's "Recent security
 *    events" card - with no new UI.
 *
 *  WHY DEDUPE AT ALL
 *    Without it, a sustained attack re-fires on every single event once the
 *    threshold is crossed - the sixth failed login alerts, so does the
 *    seventh, the eighth, every one after. One alert per entity per window
 *    is the signal; the rest is noise that trains an operator to ignore it.
 *
 *  WHY THE CHECK-AND-INSERT IS ONE ATOMIC STATEMENT UNDER AN ADVISORY LOCK
 *    A plain "SELECT to check, then INSERT if clear" leaves a window
 *    between the two statements: two correlation passes landing close
 *    together - the automatic one inside ingestEvents and a manual one, or
 *    two ingest batches seconds apart - can both see "not fired yet" before
 *    either has committed, and both insert. This reproduced on the first
 *    real-database run of this file's own test. Folding the check into the
 *    INSERT as WHERE NOT EXISTS does not fix that alone - it is still a
 *    snapshot read. pg_advisory_xact_lock does: the second call blocks
 *    until the first transaction commits, then re-runs its own NOT EXISTS
 *    check against the now-committed row and correctly finds it already
 *    there. Transaction-scoped, so it releases itself at commit.
 *
 *  EDIT THIS FILE WHEN
 *    - a new "single" or "threshold"-shaped rule earns its place - add it
 *      to RULES in detect.ts, not here; this file only needs to change for
 *      a rule that is neither shape
 *    - the dedupe window needs tuning against real traffic, not a guessed
 *      number
 */
import type { PoolClient } from "pg";
import { hasDatabase, query, transaction } from "../02-data/pool.js";
import type { Severity } from "../02-observability/siem.js";
import {
  RULES,
  MAX_SAMPLE_REFS,
  matchesEvent,
  runDetections,
  type Detection,
  type DetectionRule,
  type EventRow,
} from "./detect.js";
import type { CanonicalEvent } from "./event.js";

// How long a fired alert suppresses a re-fire for the same entity. Wider
// than any rule's own detection window on purpose: the attack that
// triggered it is still ongoing for a while after the threshold is first
// crossed, and that whole continuation should be the one alert already
// raised, not a second one.
export const DEDUPE_WINDOW_MINUTES = 15;

// Derived from the rule table itself, not a separate guess, so these can
// never silently drift from what the rule actually checks for - the risk
// with any constant duplicated between a rule definition and the tests
// written against it.
const SSH_BRUTE_FORCE = RULES.find((r) => r.id === "ssh-brute-force")!;
export const BRUTE_FORCE_THRESHOLD = SSH_BRUTE_FORCE.count!;
export const BRUTE_FORCE_WINDOW_MINUTES = SSH_BRUTE_FORCE.windowMinutes!;

const LOGIN_AFTER_BRUTE_FORCE_ATTACK = "T1078";

// guard_event.gravity only has four levels (INFO/WARN/HIGH/CRITICAL);
// DetectionRule.severity uses the same five-level 0..4 scale as
// weakness.gravity_order (0=CRITICAL .. 4=INFO). WARN absorbs both the
// MEDIUM and LOW middle ground that guard_event's coarser scale has no
// room for - the same denormalisation-by-necessity migration 100 already
// documents for severity generally, just across a different pair of
// scales.
const GRAVITY_BY_SEVERITY: readonly Severity[] = ["CRITICAL", "HIGH", "WARN", "WARN", "INFO"];
function gravityFor(severity: number): Severity {
  return GRAVITY_BY_SEVERITY[Math.max(0, Math.min(4, Math.round(severity)))];
}

function toEventRow(e: CanonicalEvent, ref = ""): EventRow {
  return {
    ref,
    occurredAt: e.occurredAt,
    class: e.class,
    activity: e.activity,
    actor: e.actor ?? null,
    srcIp: e.srcIp ?? null,
    sourceName: e.sourceName,
    outcome: e.outcome ?? null,
    message: e.message ?? null,
  };
}

const GROUP_COLUMN: Record<NonNullable<DetectionRule["groupBy"]>, string> = {
  srcIp: "src_ip",
  actor: "actor",
  sourceName: "source_name",
};

// Which entities a just-ingested batch could plausibly have pushed over a
// rule's threshold - the scoping that keeps this a handful of rows per
// check instead of a full-table scan. The actual counting still happens
// against the database below, not against the batch: the event that
// crosses the threshold may have ingested in an earlier call entirely.
function candidateEntities(rule: DetectionRule, accepted: CanonicalEvent[]): Set<string> {
  const out = new Set<string>();
  const by = rule.groupBy ?? "srcIp";
  for (const e of accepted) {
    if (!matchesEvent(toEventRow(e), rule.match)) continue;
    const value = by === "actor" ? e.actor : by === "sourceName" ? e.sourceName : e.srcIp;
    if (value) out.add(value);
  }
  return out;
}

// A cheap, index-backed scope (migration 210's ix_event_actor/ix_event_src_ip
// cover exactly this access pattern) - deliberately not a full translation
// of the rule's match conditions into SQL. matchesEvent below is the only
// place "does this event match this rule" is decided, for both this live
// path and the on-demand detectFromDatabase path, so the two can never
// quietly disagree about what counts as a match.
async function fetchWindow(
  groupBy: NonNullable<DetectionRule["groupBy"]>,
  entity: string,
  windowMinutes: number,
): Promise<EventRow[]> {
  const column = GROUP_COLUMN[groupBy];
  const rows = await query<{
    public_ref: string;
    occurred_at: Date;
    class: string;
    activity: string;
    actor: string | null;
    src_ip: string | null;
    source_name: string;
    outcome: string | null;
    message: string | null;
  }>(
    // host(src_ip), not src_ip::text: casting inet straight to text keeps
    // a "/32" suffix (confirmed directly against Postgres while chasing
    // this down - host() is what strips it), and detectFromDatabase in
    // this same directory already uses host() for exactly that reason.
    `SELECT public_ref, occurred_at, class, activity, actor, host(src_ip) AS src_ip,
            source_name, outcome, message
       FROM event
      WHERE ${column} = $1${groupBy === "srcIp" ? "::inet" : ""}
        AND occurred_at >= now() - ($2 || ' minutes')::interval
      ORDER BY occurred_at ASC`,
    [entity, windowMinutes],
  );

  return rows.map((r) => ({
    ref: r.public_ref,
    occurredAt: new Date(r.occurred_at).toISOString(),
    class: r.class,
    activity: r.activity,
    actor: r.actor,
    srcIp: r.src_ip,
    sourceName: r.source_name,
    outcome: r.outcome,
    message: r.message,
  }));
}

async function recentFailureStreak(
  srcIp: string,
  beforeIso: string,
  windowMinutes: number,
): Promise<{ count: number; sampleRefs: string[] }> {
  const rows = await query<{ public_ref: string }>(
    `SELECT public_ref
       FROM event
      WHERE class = 'authentication'
        AND outcome = 'failure'
        AND src_ip = $1::inet
        AND occurred_at <  $2
        AND occurred_at >= $2::timestamptz - ($3 || ' minutes')::interval
      ORDER BY occurred_at ASC`,
    [srcIp, beforeIso, windowMinutes],
  );
  return {
    count: rows.length,
    sampleRefs: rows.slice(0, MAX_SAMPLE_REFS).map((r) => r.public_ref),
  };
}

async function fire(params: {
  ruleId: string;
  entity: string;
  severity: number;
  attack: string;
  count: number;
  sampleRefs: string[];
  originAddress: string | null;
}): Promise<void> {
  const signal = `CORRELATION_${params.ruleId}`;
  const detail = {
    entity: params.entity,
    count: params.count,
    attack: params.attack,
    sampleRefs: params.sampleRefs,
  };

  const inserted = await transaction(async (client: PoolClient) => {
    await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
      `${signal}:${params.entity}`,
    ]);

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
        gravityFor(params.severity),
        signal,
        params.originAddress,
        `corr:${params.ruleId}`,
        JSON.stringify(detail),
        JSON.stringify({ entity: params.entity }),
        DEDUPE_WINDOW_MINUTES,
      ],
    );
    return result.rows.length > 0;
  });

  // Not routed through siem(): that would dispatch to every registered
  // sink, including guardEventSink - which does its own unconditional
  // INSERT, recreating the exact duplicate the transaction above exists to
  // prevent. The admin overview and /api/events both read guard_event
  // straight from the database once one is configured (07-routes/admin.ts,
  // 07-routes/events.ts) - the only case runCorrelationPass ever reaches
  // this far, since it returns early without one - so siem()'s in-memory
  // ring buffer has no reader left to serve here.
  if (inserted) {
    console.log(
      `[correlate] fired ${signal} for ${params.entity} ` +
        `(count=${params.count}, attack=${params.attack})`,
    );
  }
}

async function fireDetection(rule: DetectionRule, detection: Detection): Promise<void> {
  await fire({
    ruleId: detection.rule,
    entity: detection.entity ?? "unknown",
    severity: detection.severity,
    attack: detection.attack,
    count: detection.count,
    sampleRefs: detection.sampleRefs,
    // origin_address is inet - only populate it when the entity actually
    // is one. An actor- or sourceName-grouped hit's entity is an account
    // or hostname, not an address; detail.entity already carries it.
    originAddress: rule.groupBy === "srcIp" ? detection.entity : null,
  });
}

// The highest-value signal a SOC actually acts on: did the attack work.
// A success is checked against the failure streak from the SAME address
// immediately before it, not the batch's own failures - the burst that
// mattered may have ingested in an earlier call entirely. This is the one
// rule in this file not driven by RULES - see the module header for why.
async function checkLoginAfterBruteForce(accepted: CanonicalEvent[]): Promise<void> {
  const successes = accepted.filter(
    (e) => e.class === "authentication" && e.outcome === "success" && e.srcIp,
  );

  for (const success of successes) {
    const srcIp = success.srcIp as string;
    const streak = await recentFailureStreak(srcIp, success.occurredAt, BRUTE_FORCE_WINDOW_MINUTES);
    if (streak.count < BRUTE_FORCE_THRESHOLD) continue;

    await fire({
      ruleId: "LOGIN_AFTER_BRUTE_FORCE",
      entity: srcIp,
      severity: 0,
      attack: LOGIN_AFTER_BRUTE_FORCE_ATTACK,
      count: streak.count,
      sampleRefs: streak.sampleRefs,
      originAddress: srcIp,
    });
  }
}

// Scoped to the actors/addresses this batch actually touched, not a
// full-table scan - the batch is already in hand, and nothing outside it
// changed anything a threshold rule here cares about.
export async function runCorrelationPass(accepted: CanonicalEvent[]): Promise<void> {
  if (!hasDatabase()) return;

  const singleRules = RULES.filter((r) => r.kind === "single");
  if (singleRules.length > 0) {
    const rows = accepted.map((e) => toEventRow(e));
    for (const detection of runDetections(rows, singleRules)) {
      const rule = singleRules.find((r) => r.id === detection.rule)!;
      await fireDetection(rule, detection);
    }
  }

  for (const rule of RULES) {
    if (rule.kind !== "threshold") continue;
    const windowMinutes = rule.windowMinutes ?? 5;
    const by = rule.groupBy ?? "srcIp";

    for (const entity of candidateEntities(rule, accepted)) {
      const window = await fetchWindow(by, entity, windowMinutes);
      const matched = window.filter((r) => matchesEvent(r, rule.match));
      for (const detection of runDetections(matched, [rule])) {
        await fireDetection(rule, detection);
      }
    }
  }

  await checkLoginAfterBruteForce(accepted);
}
