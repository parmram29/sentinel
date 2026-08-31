/**
 * ===========================================================================
 *  6.8  PULL REQUESTS - auditing before the merge, not after it
 * ===========================================================================
 *
 *  WHY NOT push
 *    A push event on the default branch arrives AFTER the change has been
 *    merged. Reporting a committed credential at that point is still useful,
 *    but the moment to have said it was while somebody could still decide
 *    not to merge. A pull request is that moment.
 *
 *  WHY THE WHOLE FILE IS AUDITED AND ONLY THE DIFF IS ANNOTATED
 *    Context decides whether something is a vulnerability. A concatenated
 *    query on line 12 may be safe because line 400 validates the input, and
 *    a model shown only the changed hunk cannot know that. So the model gets
 *    the whole file.
 *
 *    Comments then go only on lines this pull request touched (3.12), because
 *    a reviewer who opens a one-line change and finds forty comments about
 *    code they did not write stops reading all of them.
 *
 *  WHY THIS RUNS INLINE RATHER THAN THROUGH THE QUEUE
 *    The push path enqueues, because nobody is waiting and the work should
 *    be spread out. Here somebody IS waiting: a pull request with no result
 *    yet is a pull request that gets merged without one.
 *
 *    The budget still applies. This calls the same audit path the route does,
 *    with a hold taken and settled around it - the defect the push webhook
 *    had is not reintroduced here by copying it.
 *
 *  EDIT THIS FILE WHEN
 *    - you want to react to more pull request actions
 *    - the file cap or extension list changes
 */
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
import { publishReview, type FileFindings } from "./review.js";
import type { AuditResult } from "../../types.js";

const AUDITABLE = /\.(ts|tsx|js|jsx|py|go|rb|java|cs|php|tf|yaml|yml|json|toml|sh)$/i;

/** A cap, because a 300-file pull request must not become 300 model calls. */
const MAX_FILES = 15;
const FILE_CAP = 50_000;

export interface PullRequestEvent {
  action: string;
  repo: string;
  pullNumber: number;
  headSha: string;
}

/** Which actions are worth auditing. */
const ACTIONABLE = new Set(["opened", "synchronize", "reopened", "ready_for_review"]);

export function shouldAudit(action: string): boolean {
  // "synchronize" is GitHub's name for "the author pushed more commits".
  // Skipping it would mean auditing the first version of a pull request and
  // then never looking again, which is worse than not looking at all: the
  // green tick would refer to code that is no longer there.
  return ACTIONABLE.has(action);
}

export async function auditPullRequest(event: PullRequestEvent): Promise<void> {
  const { repo, pullNumber, headSha } = event;
  const rid = `pr:${repo}#${pullNumber}`;

  if (!hasGithub()) {
    siem("WARN", "PR_AUDIT_SKIPPED", "github", rid, {
      reason: "no GITHUB_TOKEN, so there is nowhere to report the result",
    });
    return;
  }

  // Tell the reviewer something is happening. A pull request that sits with
  // no status looks like a tool that is not installed.
  await setCommitStatus(repo, headSha, "pending", "Sentinel is auditing the changes").catch(
    () => {},
  );

  try {
    const diff = await pullRequestDiff(repo, pullNumber);
    const changed = parseUnifiedDiff(diff).filter((f) => AUDITABLE.test(f.path));

    if (changed.length === 0) {
      await setCommitStatus(repo, headSha, "success", "No auditable files changed");
      return;
    }

    const files: FileFindings[] = [];

    for (const file of changed.slice(0, MAX_FILES)) {
      // The whole file at the HEAD of the pull request, not the diff. See the
      // note at the top for why context matters.
      const source = await fileAtRef(repo, headSha, file.path);
      if (!source) continue;

      const payload = source.slice(0, FILE_CAP);

      // THE BUDGET. The push webhook used to skip this, and every push spent
      // outside the monthly ceiling. Doing it here means a pull request
      // cannot do the same.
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

        // RECORD, THEN SETTLE - the same order the queue worker uses, and the
        // reason is the inspection id. Settling first means the ledger entry
        // cannot point at the inspection it paid for, so a spend_entry row
        // exists with nothing to explain it.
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
        // The hold must go back. Skipping this on an error path is how a
        // ceiling quietly falls every time a provider times out.
        await abandonBudget(acquired).catch(() => {});
        siem("HIGH", "PR_AUDIT_ERROR", "github", rid, {
          path: file.path,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    const outcome = await publishReview(repo, pullNumber, headSha, files, changed);

    siem("INFO", "PR_AUDIT_COMPLETE", "github", rid, {
      repo,
      pullNumber,
      filesAudited: files.length,
      ...outcome,
    });
  } catch (err) {
    // A failure to audit must not leave a "pending" status on the pull
    // request for ever - that is indistinguishable from a hung tool, and it
    // blocks anybody who made this check required.
    await setCommitStatus(
      repo,
      headSha,
      "error",
      "Sentinel could not complete the audit",
    ).catch(() => {});

    siem("HIGH", "PR_AUDIT_FAILED", "github", rid, {
      error: err instanceof Error ? err.message : String(err),
    });
  }
}
