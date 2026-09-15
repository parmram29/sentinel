/**
 * ===========================================================================
 *  3.24  THE PARSER DISPATCHER - a raw line becomes a canonical event
 * ===========================================================================
 *
 *  WHAT THIS COMPOSES
 *    Ingestion is two questions asked in order. The envelope parser (3.21)
 *    answers "when, which host, which program, at what severity". The content
 *    parsers (3.22 sshd, 3.23 web) answer "what happened, to whom, by whom,
 *    with what outcome". This file joins them: it reads the envelope, routes
 *    the content to the parser that understands the program, and merges the
 *    two into the one canonical shape event.ts and migration 210 agree on.
 *
 *  HOW ROUTING WORKS, AND WHY IT DEGRADES INSTEAD OF DROPPING
 *    The syslog tag ("sshd", "nginx") picks the parser. A caller that already
 *    knows the source can also name it. If no parser matches, or the matched
 *    parser returns null because the specific wording was not modelled, the
 *    line still becomes an event - a generic application log carrying the
 *    envelope's severity and the full text as the message. A partly understood
 *    log is kept; nothing a shipper sends is silently dropped here. That is the
 *    same discipline event.ts states: an event that did not parse is not an
 *    event that was clean, but it is still an event.
 *
 *  WHAT IT RETURNS
 *    A plain object in CanonicalEvent shape, deliberately NOT pre-validated:
 *    it flows into ingestEvents, which validates every event the same way
 *    whether it came from a parser or straight off the HTTP endpoint. One
 *    gate, not two.
 *
 *  EDIT THIS FILE WHEN
 *    - a new content parser is added (import it and add a row to PARSERS)
 */
import type { EventClass } from "../event.js";
import { parseSyslog, type SyslogEnvelope } from "./syslog.js";
import { parseSshd } from "./sshd.js";
import { parseWebLog } from "./weblog.js";

/**
 * What a content parser extracts from the message body. Everything the
 * envelope already knows (time, host, severity) is filled in by the
 * dispatcher, so a content parser only says what the words mean.
 */
export interface ParsedContent {
  class: EventClass;
  activity: string;
  actor?: string | null;
  target?: string | null;
  srcIp?: string | null;
  dstIp?: string | null;
  outcome?: string | null;
  /** Overrides the envelope severity when the content is more specific. */
  severity?: number;
  message: string;
  raw?: Record<string, unknown>;
}

export type ContentParser = (
  content: string,
  env: SyslogEnvelope,
) => ParsedContent | null;

/**
 * Program name to parser. The key is matched against the syslog tag and
 * against an explicit sourceType a caller may pass. sshd covers auth.log;
 * nginx and apache both write the combined access format weblog reads.
 */
const PARSERS: Record<string, ContentParser> = {
  sshd: parseSshd,
  "linux-auth": parseSshd,
  nginx: parseWebLog,
  apache: parseWebLog,
  apache2: parseWebLog,
  httpd: parseWebLog,
  "web-access": parseWebLog,
};

/** The sourceType stamped on an event, so a query can filter by kind of log. */
function sourceTypeFor(parserKey: string | null, env: SyslogEnvelope): string {
  if (parserKey === "sshd" || parserKey === "linux-auth") return "linux-auth";
  if (parserKey) return "web-access";
  return env.tag ? `syslog:${env.tag}` : "syslog";
}

/**
 * Turn one raw log line into a canonical-event object ready for ingestEvents.
 *
 * `sourceName` is who sent it - a shipper's host label, used when the line
 * itself names no host. `hint` lets a caller that already knows the source
 * (a file tailer reading /var/log/auth.log) route directly instead of relying
 * on the tag.
 */
export function lineToEvent(
  line: string,
  sourceName: string,
  hint?: string,
): Record<string, unknown> {
  const env = parseSyslog(line);

  // Choose a parser: an explicit hint first, then the syslog tag.
  const key =
    (hint && PARSERS[hint] ? hint : null) ??
    (env.tag && PARSERS[env.tag] ? env.tag : null);

  const parsed = key ? PARSERS[key](env.content, env) : null;

  const base = {
    occurredAt: env.occurredAt,
    sourceName: env.host ?? sourceName,
    // severity comes from the content when it is specific, else the envelope.
    severity: parsed?.severity ?? env.severity,
  };

  if (parsed) {
    return {
      ...base,
      sourceType: sourceTypeFor(key, env),
      class: parsed.class,
      activity: parsed.activity,
      actor: parsed.actor ?? null,
      target: parsed.target ?? null,
      srcIp: parsed.srcIp ?? null,
      dstIp: parsed.dstIp ?? null,
      outcome: parsed.outcome ?? null,
      message: parsed.message,
      raw: { tag: env.tag, ...(parsed.raw ?? {}) },
    };
  }

  // No parser, or a parser that did not recognise the wording. Keep the line
  // as a generic application event so it is searchable and not lost.
  return {
    ...base,
    sourceType: sourceTypeFor(null, env),
    class: "application" as EventClass,
    activity: "log",
    message: env.content,
    raw: { tag: env.tag },
  };
}
