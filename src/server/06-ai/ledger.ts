/**
 * ===========================================================================
 *  6.10  THE AUDIT LEDGER - what the pipeline did, recorded as it happens
 * ===========================================================================
 *
 *  THE GAP THIS FILLS
 *    A stored report says what was found. It does not say what LOOKED. Four
 *    detectors can contribute, and afterwards nothing distinguishes:
 *
 *      the dependency scan ran and the lockfile was clean
 *      the dependency scan was switched off
 *      there was no lockfile to scan
 *      the dependency scan errored and the audit continued without it
 *
 *    All four produce a report with no dependency findings. Only one of them
 *    means the dependencies are fine.
 *
 *    That is 3.17's rule - "a check that did not run must never look like a
 *    check that passed" - applied to the audit pipeline rather than to a
 *    host. It was worth stating there and it is worth enforcing here.
 *
 *  WHY IT IS COLLECTED IN MEMORY AND WRITTEN ONCE
 *    runAudit has no database. It is called by the route, the queue worker,
 *    the batch endpoint and the webhook, and two of those run where there may
 *    be no connection at all. So the pipeline BUILDS a ledger and hands it
 *    back with the report; whoever persists the inspection persists the
 *    ledger in the same transaction, or nobody does.
 *
 *    That also keeps the ordering honest. Steps are appended as they finish,
 *    so step_no is the real sequence rather than a number somebody assigned
 *    afterwards from memory.
 *
 *  IT MUST NEVER BE ABLE TO FAIL AN AUDIT
 *    This is bookkeeping. An audit that succeeded and then threw while
 *    writing down that it succeeded would be the worst possible trade, so
 *    every entry point here is total: no throws, no awaits on anything that
 *    can hang, and the persistence side swallows its own errors.
 *
 *  EDIT THIS FILE WHEN
 *    - a new pipeline stage exists (add it here AND to ck_step_stage in 200)
 */

/** Which part of the pipeline. Mirrors ck_step_stage in migration 200. */
export type LedgerStage =
  | "rules"
  | "model"
  | "secret"
  | "dependency"
  | "scanner"
  | "host"
  | "merge";

/**
 * What happened, and the distinction that justifies the whole table.
 *
 *   ran      executed, and produced `found` findings
 *   off      a setting disables it, and `reason` names the setting
 *   skipped  it did not apply here, e.g. no lockfile in this payload
 *   failed   it tried and errored; the audit continued without it
 *
 * "off" and "skipped" are deliberately separate. One is a decision somebody
 * made and can reverse; the other is a property of this payload.
 */
export type LedgerOutcome = "ran" | "off" | "skipped" | "failed";

export interface LedgerStep {
  stage: LedgerStage;
  outcome: LedgerOutcome;
  /** Required for anything other than "ran" - see ck_step_reason_present. */
  reason?: string;
  found: number;
  elapsedMs?: number;
  /** Small, structured, and safe to show an operator. Never the payload. */
  detail?: Record<string, unknown>;
}

/**
 * A ledger under construction.
 *
 * Deliberately not a class. It is passed through four call sites and a plain
 * array with two helpers is easier to reason about than an object with
 * lifecycle, and impossible to leave in a half-built state.
 */
export type Ledger = LedgerStep[];

export function newLedger(): Ledger {
  return [];
}

/**
 * Record a step that ran.
 *
 * `found` is the count BEFORE merging, which is the number that cannot be
 * recovered from the stored report afterwards: once the merge in 6.5 drops a
 * model finding that duplicates a scanner's, the report shows the survivor
 * and nothing shows that two detectors saw it. That overlap is exactly what
 * phase 11 wants to reason about, and this is where it becomes recoverable.
 */
export function stepRan(
  ledger: Ledger,
  stage: LedgerStage,
  found: number,
  elapsedMs?: number,
  detail?: Record<string, unknown>,
): void {
  ledger.push({ stage, outcome: "ran", found, elapsedMs, detail });
}

/** Record a step that did not run, and why. The reason is not optional. */
export function stepNotRun(
  ledger: Ledger,
  stage: LedgerStage,
  outcome: Exclude<LedgerOutcome, "ran">,
  reason: string,
  detail?: Record<string, unknown>,
): void {
  ledger.push({ stage, outcome, found: 0, reason, detail });
}

/**
 * Time a step and record it, whatever it does.
 *
 * WHY THE FAILURE PATH RETURNS RATHER THAN RETHROWS
 *   Every detector in this pipeline is optional to the audit's success. The
 *   model call is not - it has its own error handling in 6.5 and does not go
 *   through here. For the rest, a detector that throws should cost its own
 *   findings and nothing else, and the ledger should say so out loud instead
 *   of the report quietly containing less.
 */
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

/**
 * A one-line summary per step, for the banner, a log line, or an operator
 * who wants the shape of a run without opening the database.
 */
export function describeLedger(ledger: Ledger): string[] {
  return ledger.map((s) => {
    const time = s.elapsedMs === undefined ? "" : ` ${s.elapsedMs}ms`;
    if (s.outcome !== "ran")
      return `${s.stage.padEnd(11)} ${s.outcome}${time} - ${s.reason ?? "no reason recorded"}`;

    // `found` is a count, and it counts a different thing per stage. The
    // rules step selected rules; calling those "findings" in a line an
    // operator reads would be a small lie in a product whose whole argument
    // is that it does not tell small lies.
    const noun = s.stage === "rules" ? "rule" : "finding";
    return `${s.stage.padEnd(11)} ran${time}, ${s.found} ${noun}${s.found === 1 ? "" : "s"}`;
  });
}
