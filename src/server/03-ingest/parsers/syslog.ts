

export interface SyslogEnvelope {
  
  severity: number;
  
  occurredAt: string;
  
  host: string | null;
  
  tag: string | null;
  
  content: string;
}


export function severityFromSyslog(sev: number): number {
  if (sev <= 2) return 0;
  if (sev === 3) return 1;
  if (sev === 4) return 2;
  if (sev === 5) return 3;
  return 4;
}


function withAssumedYear(month: number, rest: string): string {
  const now = new Date();
  let year = now.getUTCFullYear();
  
  if (month > now.getUTCMonth() + 1) year -= 1;
  return `${year} ${rest}`;
}

const MONTHS: Record<string, number> = {
  Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6,
  Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12,
};


const FUTURE_SKEW_MS = 10 * 60_000;


function resolve3164(stamp: string): string {
  const parsed = Date.parse(stamp);
  if (Number.isNaN(parsed)) return new Date().toISOString();
  if (parsed > Date.now() + FUTURE_SKEW_MS) return new Date().toISOString();
  return new Date(parsed).toISOString();
}


export function parseSyslog(line: string): SyslogEnvelope {
  const trimmed = line.replace(/\0/g, "").trim();

  let severity = 4;
  let rest = trimmed;

  
  const pri = trimmed.match(/^<(\d{1,3})>(.*)$/s);
  if (pri) {
    severity = severityFromSyslog(Number(pri[1]) % 8);
    rest = pri[2];
  }

  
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

  
  return {
    severity,
    occurredAt: new Date().toISOString(),
    host: null,
    tag: null,
    content: rest,
  };
}
