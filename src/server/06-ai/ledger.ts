


export type LedgerStage =
  | "rules"
  | "model"
  | "secret"
  | "dependency"
  | "scanner"
  | "host"
  | "merge";


export type LedgerOutcome = "ran" | "off" | "skipped" | "failed";

export interface LedgerStep {
  stage: LedgerStage;
  outcome: LedgerOutcome;
  
  reason?: string;
  found: number;
  elapsedMs?: number;
  
  detail?: Record<string, unknown>;
}


export type Ledger = LedgerStep[];

export function newLedger(): Ledger {
  return [];
}


export function stepRan(
  ledger: Ledger,
  stage: LedgerStage,
  found: number,
  elapsedMs?: number,
  detail?: Record<string, unknown>,
): void {
  ledger.push({ stage, outcome: "ran", found, elapsedMs, detail });
}


export function stepNotRun(
  ledger: Ledger,
  stage: LedgerStage,
  outcome: Exclude<LedgerOutcome, "ran">,
  reason: string,
  detail?: Record<string, unknown>,
): void {
  ledger.push({ stage, outcome, found: 0, reason, detail });
}


export async function timeStep<T>(
  ledger: Ledger,
  stage: LedgerStage,
  count: (value: T) => number,
  work: () => Promise<T>,
  fallback: T,
): Promise<T> {
  const started = Date.now();
  try {
    const value = await work();
    stepRan(ledger, stage, count(value), Date.now() - started);
    return value;
  } catch (err: any) {
    ledger.push({
      stage,
      outcome: "failed",
      found: 0,
      reason: String(err?.message ?? err).slice(0, 300),
      elapsedMs: Date.now() - started,
    });
    return fallback;
  }
}


export function describeLedger(ledger: Ledger): string[] {
  return ledger.map((s) => {
    const time = s.elapsedMs === undefined ? "" : ` ${s.elapsedMs}ms`;
    if (s.outcome !== "ran")
      return `${s.stage.padEnd(11)} ${s.outcome}${time} - ${s.reason ?? "no reason recorded"}`;

    
    
    
    
    const noun = s.stage === "rules" ? "rule" : "finding";
    return `${s.stage.padEnd(11)} ran${time}, ${s.found} ${noun}${s.found === 1 ? "" : "s"}`;
  });
}
