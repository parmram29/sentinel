
import { siem } from "../02-observability/siem.js";
import { recordInspection } from "../02-data/inspection.js";
import { acquireBudget, settleBudget, abandonBudget } from "../06-ai/budget.js";
import { runAudit } from "../06-ai/audit.js";
import { actualCost } from "../../lib/estimate.js";
import { rateFor } from "../01-config/models.js";
import { MAX_TOKENS } from "../01-config/limits.js";
import { providerFor } from "../01-config/env.js";
import { parseUnifiedDiff } from "../03-detect/diff.js";
import { fileAtRef, pullRequestDiff, hasGithub, setCommitStatus } from "./client.js";
import { hasGithubApp, installationToken } from "./app-auth.js";
import { publishReview, type FileFindings } from "./review.js";
import type { AuditResult } from "../../types.js";

const AUDITABLE = /\.(ts|tsx|js|jsx|py|go|rb|java|cs|php|tf|yaml|yml|json|toml|sh)$/i;


const MAX_FILES = 15;
const FILE_CAP = 50_000;

export interface PullRequestEvent {
  action: string;
  repo: string;
  pullNumber: number;
  headSha: string;

  installationId?: number;
}


const ACTIONABLE = new Set(["opened", "synchronize", "reopened", "ready_for_review"]);

export function shouldAudit(action: string): boolean {
  
  
  
  
  return ACTIONABLE.has(action);
}

export async function auditPullRequest(event: PullRequestEvent): Promise<void> {
  const { repo, pullNumber, headSha, installationId } = event;
  const rid = `pr:${repo}#${pullNumber}`;




  const usingApp = installationId !== undefined && hasGithubApp();
  if (!usingApp && !hasGithub()) {
    siem("WARN", "PR_AUDIT_SKIPPED", "github", rid, {
      reason: "no GitHub credential, so there is nowhere to report the result",
    });
    return;
  }

  let token: string | undefined;
  if (usingApp) {
    try {
      token = await installationToken(installationId!);
    } catch (err) {
      siem("HIGH", "PR_AUDIT_FAILED", "github", rid, {
        reason: "could not mint installation token",
        error: err instanceof Error ? err.message : String(err),
      });
      return;
    }
  }



  await setCommitStatus(
    repo,
    headSha,
    "pending",
    "Sentinel is auditing the changes",
    undefined,
    token,
  ).catch(() => {});

  try {
    const diff = await pullRequestDiff(repo, pullNumber, token);
    const changed = parseUnifiedDiff(diff).filter((f) => AUDITABLE.test(f.path));

    if (changed.length === 0) {
      await setCommitStatus(
        repo,
        headSha,
        "success",
        "No auditable files changed",
        undefined,
        token,
      );
      return;
    }

    const files: FileFindings[] = [];

    for (const file of changed.slice(0, MAX_FILES)) {
      
      
      const source = await fileAtRef(repo, headSha, file.path, token);
      if (!source) continue;

      const payload = source.slice(0, FILE_CAP);

      
      
      
      const acquired = await acquireBudget(payload.length, MAX_TOKENS, false);
      if (!acquired) {
        siem("WARN", "PR_AUDIT_REFUSED", "github", rid, {
          reason: "budget exhausted",
          path: file.path,
        });
        break;
      }

      try {
        const outcome = await runAudit(
          payload,
          acquired.model,
          MAX_TOKENS,
          `${repo}/${file.path}`,
        );
        const report = outcome.report as AuditResult;

        
        
        
        
        const stored = await recordInspection({
          engagementRef: null,
          analystId: null,
          payload,
          sourceLabel: `${repo}/${file.path}`,
          provider: providerFor(acquired.model),
          model: acquired.model,
          replyRoute: outcome.path,
          report,
          tokensSent: outcome.usage?.input_tokens ?? 0,
          tokensReturned: outcome.usage?.output_tokens ?? 0,
          costUsd: actualCost(
            outcome.usage?.input_tokens ?? 0,
            outcome.usage?.output_tokens ?? 0,
            rateFor(acquired.model),
          ),
        }).catch(() => null);

        await settleBudget(
          acquired,
          acquired.model,
          outcome.usage,
          stored?.inspectionId,
        );

        files.push({ path: file.path, findings: report.findings ?? [] });
      } catch (err) {
        
        
        await abandonBudget(acquired).catch(() => {});
        siem("HIGH", "PR_AUDIT_ERROR", "github", rid, {
          path: file.path,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    const outcome = await publishReview(repo, pullNumber, headSha, files, changed, token);

    siem("INFO", "PR_AUDIT_COMPLETE", "github", rid, {
      repo,
      pullNumber,
      filesAudited: files.length,
      ...outcome,
    });
  } catch (err) {
    
    
    
    await setCommitStatus(
      repo,
      headSha,
      "error",
      "Sentinel could not complete the audit",
      undefined,
      token,
    ).catch(() => {});

    siem("HIGH", "PR_AUDIT_FAILED", "github", rid, {
      error: err instanceof Error ? err.message : String(err),
    });
  }
}
