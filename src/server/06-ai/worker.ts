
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


export async function runQueuedAudit(job: AuditJob): Promise<void> {
  const rid = `job:${job.batchId}`;

  const acquired = await acquireBudget(job.payload.length, MAX_TOKENS, false);
  if (!acquired) {
    
    
    siem("WARN", "QUEUED_AUDIT_REFUSED", "queue", rid, {
      reason: "budget exhausted",
      sourceLabel: job.sourceLabel,
    });
    return;
  }

  
  
  
  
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
    
    
    await settleBudget(acquired, acquired.model, outcome.usage).catch(() => {});
    throw err;
  }
}


export async function startAuditWorker(): Promise<boolean> {
  return workAudits(runQueuedAudit);
}
