/**
 * ===========================================================================
 *  6.6  THE AUDIT WORKER - what actually runs a queued job
 * ===========================================================================
 *
 *  WHY THIS IS NOT INSIDE THE ROUTE
 *    The route's job ends when the work is accepted. This is what happens
 *    afterwards, possibly on a different process, certainly at a different
 *    time, and possibly more than once - a job that failed halfway is retried,
 *    so this code must be safe to run twice on the same input.
 *
 *  THE ORDER MATTERS, AND IT IS THE SAME ORDER AS THE SYNCHRONOUS ROUTE
 *      1. cache        - already answered? then nothing is spent
 *      2. budget       - claim worst case, atomically
 *      3. provider     - the only slow part
 *      4. record       - inspection and weaknesses, in one transaction
 *      5. settle       - charge what it really cost
 *
 *    Steps 2 and 5 must bracket step 3 whatever happens in between. A hold
 *    that is never settled or released is money the ceiling loses for ever,
 *    and a queue is where that goes unnoticed longest - nobody is watching a
 *    background job the way they watch a request.
 *
 *  WHY A FAILURE THROWS
 *    Throwing is how pg-boss learns a job failed, which is what triggers the
 *    retry with backoff. Catching and returning quietly would mark the job
 *    complete and lose the work silently.
 *
 *  EDIT THIS FILE WHEN
 *    - the steps a queued audit performs change
 *    - a second kind of job needs a worker (a scanner run, in Phase 5)
 */
import { siem } from "../02-observability/siem.js";
import { cachedInspection, recordInspection } from "../02-data/inspection.js";
import { workAudits, type AuditJob } from "../02-data/queue.js";
import { abandonBudget, acquireBudget, settleBudget } from "./budget.js";
import { runAudit } from "./audit.js";
import { classifyAuditError } from "./errors.js";
import { providerFor } from "../01-config/env.js";
import { MAX_TOKENS } from "../01-config/limits.js";
import { rateFor } from "../01-config/models.js";
import { actualCost } from "../../lib/estimate.js";

/** Run one queued audit. Throws to fail the job and earn a retry. */
export async function runQueuedAudit(job: AuditJob): Promise<void> {
  const rid = `job:${job.batchId}`;

  const acquired = await acquireBudget(job.payload.length, MAX_TOKENS, false);
  if (!acquired) {
    // Not a transient failure: retrying in twenty seconds will not create
    // budget. Recorded and dropped rather than retried into the ground.
    siem("WARN", "QUEUED_AUDIT_REFUSED", "queue", rid, {
      reason: "budget exhausted",
      sourceLabel: job.sourceLabel,
    });
    return;
  }

  // The cache check happens AFTER the claim, unlike the synchronous route.
  // By the time a queued job runs, an earlier job in the same batch may have
  // audited an identical file - twenty copies of a config file in one folder
  // is not unusual. Releasing an unused hold is cheap; paying twice is not.
  const cached = await cachedInspection(job.payload, acquired.model).catch(() => null);
  if (cached) {
    await abandonBudget(acquired);
    siem("INFO", "QUEUED_AUDIT_CACHED", "queue", rid, {
      sourceLabel: job.sourceLabel,
      ref: cached.publicRef,
    });
    return;
  }

  let outcome;
  try {
    outcome = await runAudit(job.payload, acquired.model, MAX_TOKENS);
  } catch (err) {
    await abandonBudget(acquired).catch(() => {});
    const { kind, message } = classifyAuditError(err, acquired.model);
    siem("HIGH", "QUEUED_AUDIT_FAILED", "queue", rid, {
      sourceLabel: job.sourceLabel,
      model: acquired.model,
      kind,
    });
    // Rethrow: pg-boss retries with backoff. A wrong API key will burn its
    // three attempts and stop, which is the correct amount of persistence.
    throw new Error(`${kind}: ${message}`);
  }

  try {
    const stored = await recordInspection({
      engagementRef: job.engagementRef,
      analystId: job.analystId,
      payload: job.payload,
      sourceLabel: job.sourceLabel,
      provider: providerFor(acquired.model),
      model: acquired.model,
      replyRoute: outcome.path as "tool" | "json",
      report: outcome.report,
      tokensSent: outcome.usage?.input_tokens ?? 0,
      tokensReturned: outcome.usage?.output_tokens ?? 0,
      costUsd: actualCost(
        outcome.usage?.input_tokens ?? 0,
        outcome.usage?.output_tokens ?? 0,
        rateFor(acquired.model),
      ),
    });

    await settleBudget(acquired, acquired.model, outcome.usage, stored?.inspectionId);

    siem("INFO", "QUEUED_AUDIT_COMPLETE", "queue", rid, {
      sourceLabel: job.sourceLabel,
      model: acquired.model,
      findings: outcome.report.findings?.length ?? 0,
      ref: stored?.publicRef,
    });
  } catch (err) {
    // The provider has already been PAID. Charge the budget before rethrowing,
    // or the retry pays a second time for work the first attempt completed.
    await settleBudget(acquired, acquired.model, outcome.usage).catch(() => {});
    throw err;
  }
}

/**
 * Start consuming. Called once at startup.
 *
 * WHY THE WORKER RUNS IN THE SAME PROCESS AS THE SERVER
 *   A separate worker process is the textbook shape and is right at scale.
 *   Here it would double the deployment - two services to start, supervise
 *   and keep on the same version - to separate two things that share a
 *   database and a code path.
 *
 *   The cost is honest: a batch running flat out competes with request
 *   handling for the same event loop. With localConcurrency of one and a
 *   workload measured in tens of jobs an hour, that is not a real contention
 *   problem, and splitting them later is a deployment change rather than a
 *   rewrite. Worth writing down so the decision is visible.
 */
export async function startAuditWorker(): Promise<boolean> {
  return workAudits(runQueuedAudit);
}
