/**
 * ===========================================================================
 *  3.21  SYSLOG - the envelope every device and daemon speaks
 * ===========================================================================
 *
 *  WHAT SYSLOG IS, AND WHY IT IS THE FIRST TRANSPORT
 *    Syslog is the oldest and most universal logging format: routers,
 *    firewalls, switches, and every Unix daemon can emit it, usually with no
 *    agent to install. A SIEM that speaks syslog can ingest from hardware
 *    that will never run a shipper. That is why the escalation review
 *    (docs/SIEM-ESCALATION.md, Domain 1) lists a syslog receiver first among
 *    the data sources, and why this parser exists before any other.
 *
 *  TWO FORMATS, BOTH REAL
 *    RFC 3164 (BSD syslog, 1980s, still everywhere):
 *      <PRI>Mmm dd hh:mm:ss HOST TAG: message
 *    RFC 5424 (2009, structured):
 *      <PRI>1 ISO8601 HOST APP PROCID MSGID [SD] message
 *
 *    A receiver on a real network sees both, so this reads both, and falls
 *    back to treating an unrecognised line as a bare message rather than
 *    dropping it - a log you could not fully parse is still a log you must
 *    not lose.
 *
 *  THE PRI, AND THE SEVERITY MAP
 *    <PRI> encodes facility * 8 + severity. The severity is syslog's own
 *    0..7 scale, which this maps onto Sentinel's 0..4 (CRITICAL..INFO) so a
 *    syslog event ranks on the same scale as a finding. The mapping is stated
 *    in severityFromSyslog below rather than guessed at a call site.
 *
 *  THE 3164 YEAR PROBLEM, NAMED RATHER THAN HIDDEN
 *    RFC 3164 timestamps carry no year. The only honest options are "assume
 *    the current year" or "refuse the line", and refusing loses real logs
 *    over a format decision made in the 1980s. So the current year is
 *    assumed, and a line whose month is in the future is nudged to last year
 *    (a December log read in January). It is a heuristic, and it is the
 *    reason 5424, which has a real timestamp, is preferred when present.
 *
 *  THE 3164 TIMEZONE PROBLEM, AND WHY A FUTURE 3164 TIME BECOMES NOW
 *    A 3164 timestamp also carries no timezone: it is the SENDER's wall clock,
 *    read here as this host's local time. When the sender is in a zone ahead
 *    of us, or its clock is skewed, a log from a minute ago parses as minutes
 *    or hours in the future - and the ingest validator (3.20) rejects any
 *    future timestamp, so a legitimate recent log would be dropped. A zoneless
 *    time cannot be trusted to be genuinely future, so a 3164 time that lands
 *    beyond the same skew window the validator uses is treated as timezone or
 *    skew and replaced with the receipt time (now). The event is kept with an
 *    honest "when we saw it" rather than dropped over an offset we cannot know.
 *    5424 has a real timezone, so a future 5424 time is a real clock fault and
 *    is left to the validator to refuse.
 *
 *  EDIT THIS FILE WHEN
 *    - a device emits a dialect neither RFC quite covers (add a branch, keep
 *      the bare-message fallback as the floor)
 */

export interface SyslogEnvelope {
  /** Sentinel severity, 0 CRITICAL .. 4 INFO, mapped from the syslog PRI. */
  severity: number;
  /** When the device says it happened, as an ISO string. */
  occurredAt: string;
  /** The host the device named itself, if it did. */
  host: string | null;
  /** The program: "sshd", "nginx", "kernel". Used to route the content. */
  tag: string | null;
  /** Everything after the envelope - the actual log line to parse further. */
  content: string;
}

/**
 * Syslog severity 0..7 to Sentinel severity 0..4.
 *
 *   syslog 0 emerg / 1 alert / 2 crit  -> 0 CRITICAL
 *   syslog 3 err                       -> 1 HIGH
 *   syslog 4 warning                   -> 2 MEDIUM
 *   syslog 5 notice                    -> 3 LOW
 *   syslog 6 info / 7 debug            -> 4 INFO
 */
export function severityFromSyslog(sev: number): number {
  if (sev <= 2) return 0;
  if (sev === 3) return 1;
  if (sev === 4) return 2;
  if (sev === 5) return 3;
  return 4;
}

/** Assume the current year for a 3164 timestamp, correcting a December/January
 *  wrap so a log from last month does not land a year in the future. */
function withAssumedYear(month: number, rest: string): string {
  const now = new Date();
  let year = now.getUTCFullYear();
  // If the parsed month is more than one month ahead of now, it is last year's.
  if (month > now.getUTCMonth() + 1) year -= 1;
  return `${year} ${rest}`;
}

const MONTHS: Record<string, number> = {
  Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6,
  Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12,
};

/** The clock-skew window the ingest validator (3.20) allows on a future
 *  timestamp. A zoneless 3164 time past it is timezone or skew, not a real
 *  future event, so it is replaced with the receipt time. Kept in step with
 *  validateEvent's own 10-minute allowance. */
const FUTURE_SKEW_MS = 10 * 60_000;

/** Resolve a zoneless 3164 wall-clock stamp to an ISO string, never a future
 *  one: an unparseable or future-looking time becomes now (receipt time). */
function resolve3164(stamp: string): string {
  const parsed = Date.parse(stamp);
  if (Number.isNaN(parsed)) return new Date().toISOString();
  if (parsed > Date.now() + FUTURE_SKEW_MS) return new Date().toISOString();
  return new Date(parsed).toISOString();
}

/**
 * Parse one syslog line into its envelope. Never throws, never returns null:
 * an unparseable line becomes a bare INFO message with the raw text, because
 * losing it is worse than shaping it poorly.
 */
export function parseSyslog(line: string): SyslogEnvelope {
  const trimmed = line.replace(/\0/g, "").trim();

  let severity = 4;
  let rest = trimmed;

  // <PRI> if present. facility*8 + severity.
  const pri = trimmed.match(/^<(\d{1,3})>(.*)$/s);
  if (pri) {
    severity = severityFromSyslog(Number(pri[1]) % 8);
    rest = pri[2];
  }

  // RFC 5424: a version digit, then an ISO timestamp.
  const v5424 = rest.match(
    /^1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:\[.*?\]|-)\s*(.*)$/s,
  );
  if (v5424) {
    const [, ts, host, app, , , msg] = v5424;
    const occurredAt = Number.isNaN(Date.parse(ts))
      ? new Date().toISOString()
      : new Date(ts).toISOString();
    return {
      severity,
      occurredAt,
      host: host === "-" ? null : host,
      tag: app === "-" ? null : app,
      content: msg ?? "",
    };
  }

  // RFC 3164: "Mmm dd hh:mm:ss HOST TAG: message"
  const v3164 = rest.match(
    /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s\[]+)(?:\[\d+\])?:\s*(.*)$/s,
  );
  if (v3164) {
    const [, mon, day, time, host, tag, msg] = v3164;
    const monthNum = MONTHS[mon] ?? 1;
    const dayPad = day.padStart(2, "0");
    const stamp = withAssumedYear(monthNum, `${mon} ${dayPad} ${time}`);
    return {
      severity,
      occurredAt: resolve3164(stamp),
      host,
      tag,
      content: msg ?? "",
    };
  }

  // Neither shape. Keep the whole line as the message so nothing is lost.
  return {
    severity,
    occurredAt: new Date().toISOString(),
    host: null,
    tag: null,
    content: rest,
  };
}
