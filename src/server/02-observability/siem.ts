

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


export const eventLog: SecurityEvent[] = [];


export type EventSink = (event: SecurityEvent) => void | Promise<void>;

const sinks: EventSink[] = [];


export function registerSink(sink: EventSink): void {
  sinks.push(sink);
}


export function clearSinks(): void {
  sinks.length = 0;
}

const ICONS: Record<Severity, string> = {
  CRITICAL: "[CRIT]",
  HIGH: "[HIGH]",
  WARN: "[WARN]",
  INFO: "[INFO]",
};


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
