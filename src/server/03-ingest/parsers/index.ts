
import type { EventClass } from "../event.js";
import { parseSyslog, type SyslogEnvelope } from "./syslog.js";
import { parseSshd } from "./sshd.js";
import { parseWebLog } from "./weblog.js";


export interface ParsedContent {
  class: EventClass;
  activity: string;
  actor?: string | null;
  target?: string | null;
  srcIp?: string | null;
  dstIp?: string | null;
  outcome?: string | null;
  
  severity?: number;
  message: string;
  raw?: Record<string, unknown>;
}

export type ContentParser = (
  content: string,
  env: SyslogEnvelope,
) => ParsedContent | null;


const PARSERS: Record<string, ContentParser> = {
  sshd: parseSshd,
  "linux-auth": parseSshd,
  nginx: parseWebLog,
  apache: parseWebLog,
  apache2: parseWebLog,
  httpd: parseWebLog,
  "web-access": parseWebLog,
};


function sourceTypeFor(parserKey: string | null, env: SyslogEnvelope): string {
  if (parserKey === "sshd" || parserKey === "linux-auth") return "linux-auth";
  if (parserKey) return "web-access";
  return env.tag ? `syslog:${env.tag}` : "syslog";
}


export function lineToEvent(
  line: string,
  sourceName: string,
  hint?: string,
): Record<string, unknown> {
  const env = parseSyslog(line);

  
  const key =
    (hint && PARSERS[hint] ? hint : null) ??
    (env.tag && PARSERS[env.tag] ? env.tag : null);

  const parsed = key ? PARSERS[key](env.content, env) : null;

  const base = {
    occurredAt: env.occurredAt,
    sourceName: env.host ?? sourceName,
    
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

  
  
  return {
    ...base,
    sourceType: sourceTypeFor(null, env),
    class: "application" as EventClass,
    activity: "log",
    message: env.content,
    raw: { tag: env.tag },
  };
}
