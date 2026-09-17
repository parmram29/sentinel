/**
 * ===========================================================================
 *  3.26  DETECTION - turning a stream of events into a short list of alerts
 * ===========================================================================
 *
 *  WHERE THIS SITS
 *    Ingestion (3.20-3.25) answers "what happened", one event at a time. This
 *    answers the question a SIEM exists for: "which of those, taken together,
 *    is worth waking somebody for?" A single failed SSH login is noise; a
 *    hundred from one address in a minute is a brute-force attempt. The
 *    difference is correlation, and correlation is this file.
 *
 *  TWO RULE SHAPES, AND WHY ONLY TWO TO START
 *    single      one event is enough: root logging in directly, a known-bad
 *                token seen. A field match, nothing more.
 *    threshold   N events matching a filter, grouped by a field (a source IP,
 *                an account), inside a time window. This is the shape that
 *                catches brute force and scanning, and it is the 80% of real
 *                detections. Sequence rules ("A then B within T") are a later
 *                step, not built here.
 *
 *  STANDARDS, NOT INVENTION
 *    Every rule carries a MITRE ATT&CK technique id, so a detection maps onto
 *    the same public catalogue every other tool uses - the same reason events
 *    are OCSF-shaped and vulnerabilities come from OSV. The rule model here is
 *    deliberately Sigma-shaped (a filter plus a condition) so a real Sigma YAML
 *    importer can map onto it later without reshaping anything.
 *
 *  PURE CORE, THIN DATABASE EDGE
 *    runDetections is a pure function of (events, rules): no clock, no network,
 *    no database, so the correlation logic is tested against events written
 *    down in a test rather than against whatever a live box happens to emit.
 *    detectFromDatabase is the only part that touches Postgres, and it does
 *    nothing but fetch a window of events and hand them to the pure core.
 *
 *  MEASURED AGAINST A CORPUS
 *    A detection rule has a precision and a recall like any detector, and these
 *    are now measured, not assumed. eval/detect-corpus.json is a labelled event
 *    corpus - 12 cases, 6 firing and the rest clean, every expected detection
 *    anchored to a MITRE ATT&CK technique - and src/eval/detect-corpus.ts feeds
 *    it through the real runDetections and scores it, the same shape as the host
 *    corpus (EVAL 3). On that corpus the rules score precision 1.00 and recall
 *    1.00, Wilson lower bound 0.61 - modest because the corpus is small, which
 *    is the honest floor, not a disappointment; grow the corpus to tighten it.
 *    The clean cases (four failures, five spread beyond the window, two
 *    addresses each under the threshold) are the half that proves these are
 *    detectors and not tripwires. The corpus test is the regression guard.
 *
 *  EDIT THIS FILE WHEN
 *    - a detection rule is added (add it to RULES, give it an ATT&CK id), or
 *      the rule model grows a new shape.
 */
import { query, hasDatabase } from "../02-data/pool.js";

/** The fields a rule may match on. All optional; all must hold to match. */
export interface EventMatch {
  class?: string;
  activity?: string;
  outcome?: string;
  actor?: string;
  /** Case-insensitive substring of the message. */
  messageIncludes?: string;
}

/**
 * One detection rule. A single interface rather than a discriminated union,
 * because this project compiles without strictNullChecks and a union does not
 * narrow on `kind` without it (see 3.20). `kind` says which fields are read;
 * the threshold fields are present exactly when kind is "threshold".
 */
export interface DetectionRule {
  id: string;
  title: string;
  /** Sentinel severity, 0 CRITICAL .. 4 INFO, the same scale findings use. */
  severity: number;
  /** MITRE ATT&CK technique, e.g. "T1110". */
  attack: string;
  kind: "single" | "threshold";
  match: EventMatch;
  /** threshold: the field whose value groups events, e.g. "srcIp". */
  groupBy?: "srcIp" | "actor" | "sourceName";
  /** threshold: fire when a group reaches this many events in the window. */
  count?: number;
  /** threshold: the sliding window, in minutes. */
  windowMinutes?: number;
}

/** One event, normalised for detection. The DB edge maps rows to this. */
export interface EventRow {
  ref: string;
  occurredAt: string;
  class: string;
  activity: string;
  actor: string | null;
  srcIp: string | null;
  sourceName: string;
  outcome: string | null;
  message: string | null;
}

export interface Detection {
  rule: string;
  title: string;
  severity: number;
  attack: string;
  /** The grouped value that triggered a threshold rule (an IP, an account). */
  entity: string | null;
  /** How many events made up the detection. */
  count: number;
  firstSeen: string;
  lastSeen: string;
  /** public_refs of the triggering events, capped so one flood is not endless. */
  sampleRefs: string[];
  message: string;
}

/**
 * The starter rule set. Small and defended, not a dump of a community pack:
 * each one is a shape the ingest parsers actually produce, and each cites the
 * technique it detects.
 */
export const RULES: DetectionRule[] = [
  {
    id: "ssh-brute-force",
    title: "SSH brute force: repeated failed logins from one source",
    severity: 1,
    attack: "T1110",
    kind: "threshold",
    match: { class: "authentication", activity: "failed-login" },
    groupBy: "srcIp",
    count: 5,
    windowMinutes: 5,
  },
  {
    id: "web-probe",
    title: "Web scanning: many rejected requests from one source",
    severity: 2,
    attack: "T1595",
    kind: "threshold",
    match: { class: "network", outcome: "failure" },
    groupBy: "srcIp",
    count: 20,
    windowMinutes: 5,
  },
  {
    id: "root-direct-login",
    title: "Direct root login succeeded",
    severity: 2,
    attack: "T1078.003",
    kind: "single",
    match: { class: "authentication", activity: "login", actor: "root", outcome: "success" },
  },
];

/** Cap on how many event refs a single detection carries. */
const MAX_SAMPLE_REFS = 20;

/** Does one event satisfy a match? Every provided field must hold. */
export function matchesEvent(e: EventRow, m: EventMatch): boolean {
  if (m.class && e.class !== m.class) return false;
  if (m.activity && e.activity !== m.activity) return false;
  if (m.outcome && e.outcome !== m.outcome) return false;
  if (m.actor && e.actor !== m.actor) return false;
  if (m.messageIncludes &&
      !(e.message ?? "").toLowerCase().includes(m.messageIncludes.toLowerCase()))
    return false;
  return true;
}

function groupValue(e: EventRow, by: NonNullable<DetectionRule["groupBy"]>): string | null {
  if (by === "srcIp") return e.srcIp;
  if (by === "actor") return e.actor;
  return e.sourceName;
}

/**
 * The widest run of events, all within `windowMs` of the first, from a list
 * sorted by time. Classic two-pointer sliding window: it answers "did this
 * group ever reach N events inside the window", which is exactly a threshold
 * rule. Returns the peak run, or null if the group never met the count.
 */
function peakWindow(events: EventRow[], windowMs: number, count: number): EventRow[] | null {
  let best: EventRow[] | null = null;
  let start = 0;
  for (let end = 0; end < events.length; end++) {
    while (Date.parse(events[end].occurredAt) - Date.parse(events[start].occurredAt) > windowMs)
      start++;
    const run = end - start + 1;
    if (run >= count && (!best || run > best.length)) best = events.slice(start, end + 1);
  }
  return best;
}

function toDetection(rule: DetectionRule, entity: string | null, events: EventRow[]): Detection {
  const times = events.map((e) => e.occurredAt).sort();
  const who = entity ? ` from ${entity}` : "";
  return {
    rule: rule.id,
    title: rule.title,
    severity: rule.severity,
    attack: rule.attack,
    entity,
    count: events.length,
    firstSeen: times[0],
    lastSeen: times[times.length - 1],
    sampleRefs: events.slice(0, MAX_SAMPLE_REFS).map((e) => e.ref),
    message: `${rule.title}${who}: ${events.length} event(s), ATT&CK ${rule.attack}.`,
  };
}

/**
 * The pure core. Evaluate every rule over the events and return the detections,
 * worst (lowest severity number) first. No clock, no I/O.
 */
export function runDetections(events: EventRow[], rules: DetectionRule[] = RULES): Detection[] {
  const out: Detection[] = [];

  for (const rule of rules) {
    const matched = events.filter((e) => matchesEvent(e, rule.match));
    if (matched.length === 0) continue;

    if (rule.kind === "single") {
      // One detection per matching event: a single-event rule is its own alert.
      for (const e of matched) out.push(toDetection(rule, e.actor ?? e.srcIp ?? null, [e]));
      continue;
    }

    // threshold: group, then find the peak window per group.
    const by = rule.groupBy ?? "srcIp";
    const windowMs = (rule.windowMinutes ?? 5) * 60_000;
    const need = rule.count ?? 5;

    const groups = new Map<string, EventRow[]>();
    for (const e of matched) {
      const key = groupValue(e, by);
      if (key == null) continue; // cannot group an event with no such field
      (groups.get(key) ?? groups.set(key, []).get(key)!).push(e);
    }

    for (const [entity, groupEvents] of groups) {
      const sorted = [...groupEvents].sort(
        (a, b) => Date.parse(a.occurredAt) - Date.parse(b.occurredAt),
      );
      const peak = peakWindow(sorted, windowMs, need);
      if (peak) out.push(toDetection(rule, entity, peak));
    }
  }

  // Worst first: lower severity number is more severe, then more events.
  return out.sort((a, b) => a.severity - b.severity || b.count - a.count);
}

/**
 * The database edge. Fetch a window of recent events and run the rules over
 * them. In memory over a bounded window on purpose: at SIEM scale this pushes
 * into SQL, but a bounded recent window is the honest first step and keeps the
 * correlation logic in one tested place.
 */
export async function detectFromDatabase(
  sinceMinutes = 1440,
  limit = 5000,
): Promise<{ detections: Detection[]; evaluated: number; sinceMinutes: number }> {
  if (!hasDatabase()) return { detections: [], evaluated: 0, sinceMinutes };

  const rows = await query<{
    ref: string;
    occurred_at: string | Date;
    class: string;
    activity: string;
    actor: string | null;
    src_ip: string | null;
    source_name: string;
    outcome: string | null;
    message: string | null;
  }>(
    `SELECT public_ref AS ref, occurred_at, class, activity, actor,
            host(src_ip) AS src_ip, source_name, outcome, message
       FROM event
      WHERE occurred_at >= now() - make_interval(mins => $1)
      ORDER BY occurred_at ASC
      LIMIT $2`,
    [sinceMinutes, limit],
  );

  const events: EventRow[] = rows.map((r) => ({
    ref: r.ref,
    // pg returns a Date for timestamptz by default, an ISO string when the
    // type parser is off; new Date accepts either, so normalise unconditionally.
    occurredAt: new Date(r.occurred_at).toISOString(),
    class: r.class,
    activity: r.activity,
    actor: r.actor,
    srcIp: r.src_ip,
    sourceName: r.source_name,
    outcome: r.outcome,
    message: r.message,
  }));

  return { detections: runDetections(events), evaluated: events.length, sinceMinutes };
}
