
import { query, hasDatabase } from "../02-data/pool.js";


export interface EventMatch {
  class?: string;
  activity?: string;
  outcome?: string;
  actor?: string;
  
  messageIncludes?: string;
}


export interface DetectionRule {
  id: string;
  title: string;
  
  severity: number;
  
  attack: string;
  kind: "single" | "threshold";
  match: EventMatch;
  
  groupBy?: "srcIp" | "actor" | "sourceName";
  
  count?: number;
  
  windowMinutes?: number;
}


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
  
  entity: string | null;
  
  count: number;
  firstSeen: string;
  lastSeen: string;
  
  sampleRefs: string[];
  message: string;
}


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
    // Same pattern as ssh-brute-force, grouped by account instead of
    // address - the two catch different shapes of the same attack: one
    // source trying many accounts (srcIp) versus one account being tried
    // from many sources, or through a rotating-IP botnet (actor). A rule
    // engine that only had one of these would miss the other.
    id: "ssh-brute-force-by-actor",
    title: "SSH brute force: repeated failed logins against one account",
    severity: 1,
    attack: "T1110",
    kind: "threshold",
    match: { class: "authentication", activity: "failed-login" },
    groupBy: "actor",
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


export const MAX_SAMPLE_REFS = 20;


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


export function runDetections(events: EventRow[], rules: DetectionRule[] = RULES): Detection[] {
  const out: Detection[] = [];

  for (const rule of rules) {
    const matched = events.filter((e) => matchesEvent(e, rule.match));
    if (matched.length === 0) continue;

    if (rule.kind === "single") {
      
      for (const e of matched) out.push(toDetection(rule, e.actor ?? e.srcIp ?? null, [e]));
      continue;
    }

    
    const by = rule.groupBy ?? "srcIp";
    const windowMs = (rule.windowMinutes ?? 5) * 60_000;
    const need = rule.count ?? 5;

    const groups = new Map<string, EventRow[]>();
    for (const e of matched) {
      const key = groupValue(e, by);
      if (key == null) continue; 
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

  
  return out.sort((a, b) => a.severity - b.severity || b.count - a.count);
}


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
