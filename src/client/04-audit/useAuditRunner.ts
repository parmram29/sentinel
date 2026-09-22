/**
 * ===========================================================================
 *  C4.2  AUDIT RUNNER - run one audit, or run the whole folder
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Owns everything about running an audit: the in-flight flags, the money
 *    spent this run, and both entry points - one file, or all of them.
 *
 *  THE BATCH RULE THAT MATTERS
 *    Two DIFFERENT numbers are used, on purpose:
 *
 *      before each file   a worst-case ESTIMATE, to decide whether starting
 *                         this file is affordable
 *      after each file    the REAL cost the provider reported, added to the
 *                         running total
 *
 *    Using estimates for both would drift: over forty files a 20% overestimate
 *    compounds into a badly wrong total. Because admission is gated on worst
 *    case while accounting uses real spend, a run usually covers MORE files
 *    than the conservative number on the button - a pleasant surprise rather
 *    than an unpleasant one.
 *
 *  WHY IT IS SEQUENTIAL, NOT PARALLEL
 *    Whether file 12 may start depends on what files 1-11 actually cost. You
 *    cannot know that if they are all in flight at once. (The server also
 *    rate-limits audits, so parallel requests would trip that too.)
 *
 *  WHY ONE FAILURE DOES NOT ABANDON THE BATCH - BUT SOME DO
 *    A single unparseable file should not stop the other thirty-nine. But a
 *    budget or authorisation failure will hit every remaining file identically,
 *    so continuing would just produce thirty-nine more of the same error.
 *
 *  SCALE (5k users)
 *    Audits run one at a time from the BROWSER, so a 40-file batch is 40
 *    sequential round trips and the tab must stay open. For real volume, POST
 *    the batch to a server-side job queue (BullMQ/SQS) with a small worker
 *    pool and stream progress back over SSE.
 *
 *  EDIT THIS FILE WHEN
 *    - the batch needs different stop conditions
 *    - you move batching to the server
 */
import { useState } from "react";
import type { AuditResult, LoadedFile } from "../../types";
import { AuditHttpError, performAudit } from "../../services/auditService";
import { estimateCost, formatUsd, type ModelRate } from "../../lib/estimate";
import type { Editor } from "./useEditor";

/**
 * Errors that will recur identically on every remaining file, so the batch
 * should stop rather than fail the rest one by one. A 429 rate limit is NOT
 * here - that one is retryable and handled separately (below), so a big batch
 * paces itself to completion instead of stopping at the first limit.
 */
const FATAL_FOR_BATCH = /budget|exhausted|daily limit|denied|authoriz|Authentication/i;

/** How many times to wait out a 429 on the same file before skipping it. */
const MAX_RATE_RETRIES = 8;
/** Fallback pause when a 429 arrives without a Retry-After header. */
const DEFAULT_RATE_WAIT_MS = 15_000;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Options {
  editor: Editor;
  files: LoadedFile[];
  activePath: string | null;
  setActivePath: (p: string | null) => void;
  patchFile: (path: string, patch: Partial<LoadedFile>) => void;
  isOversized: (f: LoadedFile) => boolean;
  saveToHistory: (r: AuditResult, input: string, filePath?: string) => void;
  /** Present only for operators - without pricing there is nothing to project. */
  pricing: { rate: ModelRate; maxOutputTokens: number; runBudgetUsd: number } | null;
  /**
   * Obtain a challenge token, when this server challenges anonymous traffic.
   *
   * A FUNCTION RATHER THAN A VALUE, because a token is single use and expires
   * in minutes (3.16). Holding one in state would mean the first audit
   * succeeded and every audit after it failed with a message about a
   * duplicate token, which reads as a broken CAPTCHA rather than as a stale
   * one. Returns null where nothing is configured, and for operators, who are
   * never challenged.
   */
  getCaptchaToken?: () => Promise<string | null>;
}

export function useAuditRunner(opts: Options) {
  const { editor, files, activePath, setActivePath, patchFile } = opts;

  const [isAuditing, setIsAuditing] = useState(false);
  const [spentUsd, setSpentUsd] = useState(0);
  const [isBatchRunning, setIsBatchRunning] = useState(false);
  const [batchCurrent, setBatchCurrent] = useState<string | null>(null);
  const [batchStop, setBatchStop] = useState<string | null>(null);

  const resetSpend = () => {
    setSpentUsd(0);
    setBatchStop(null);
  };

  // -------------------------------------------------------------------------
  // C4.2.1  One audit
  // -------------------------------------------------------------------------
  const runAudit = async (payload?: string) => {
    const code = payload ?? editor.inputCode;
    if (!code.trim()) return;

    setIsAuditing(true);
    editor.setError(null);
    editor.setAuditResult(null);

    // Only attribute the result to a file when auditing that file's content.
    const path = payload === undefined ? activePath : null;
    if (path) patchFile(path, { status: "auditing" });

    try {
      const { result, usage } = await performAudit(code, await opts.getCaptchaToken?.());
      editor.setAuditResult(result);
      setSpentUsd((s) => s + usage.costUsd);
      opts.saveToHistory(result, code, path ?? undefined);
      // Keep the result ON the file, so switching away and back does not lose
      // it and the list can show what has already been covered.
      if (path)
        patchFile(path, { status: "done", result, error: undefined });
    } catch (err: any) {
      const message = err.message || "An error occurred during the audit.";
      editor.setError(message);
      if (path) patchFile(path, { status: "error", error: message });
    } finally {
      setIsAuditing(false);
    }
  };

  // -------------------------------------------------------------------------
  // C4.2.2  Audit every pending file
  // -------------------------------------------------------------------------
  const runBatchAudit = async () => {
    const queue = files.filter(
      (f) => f.status !== "done" && !opts.isOversized(f),
    );
    if (queue.length === 0) return;

    setIsBatchRunning(true);
    editor.setError(null);
    setBatchStop(null);

    let spent = spentUsd;
    let completed = 0;

    batch: for (const file of queue) {
      // Project ahead only when we have pricing. For a non-operator the
      // server's own budget is the stop, and it says so clearly when it trips.
      if (opts.pricing) {
        const { rate, maxOutputTokens, runBudgetUsd } = opts.pricing;
        const projected = estimateCost(file.content.length, maxOutputTokens, rate);
        if (spent + projected > runBudgetUsd) {
          setBatchStop(
            `Stopped at the ${formatUsd(runBudgetUsd)} run limit after ${completed} file${completed === 1 ? "" : "s"}. ` +
              `${queue.length - completed} not audited. Raise AUDIT_RUN_BUDGET_USD or audit the rest individually.`,
          );
          break;
        }
      }

      setBatchCurrent(file.path);
      patchFile(file.path, { status: "auditing" });

      // Wait out a rate limit rather than abandoning the batch. On a 429 the
      // server sends Retry-After, so a big batch paces itself to completion
      // instead of stopping at the first limit. Only a genuinely fatal error
      // (budget, auth) stops the whole run.
      for (let attempt = 0; ; attempt++) {
        try {
          // One token per file, not one per batch: each is a separate request
          // the server challenges separately, and a token is single use.
          const { result, usage } = await performAudit(
            file.content,
            await opts.getCaptchaToken?.(),
          );
          spent += usage.costUsd;
          setSpentUsd(spent);
          completed++;
          patchFile(file.path, { status: "done", result, error: undefined });
          opts.saveToHistory(result, file.content, file.path);

          // Show progress as it happens rather than only at the end.
          setActivePath(file.path);
          editor.setInputCode(file.content);
          editor.setAuditResult(result);
          break;
        } catch (err: any) {
          // Retryable rate limit: pause the exact time the server asked for,
          // then try the SAME file again, up to a bound.
          if (
            err instanceof AuditHttpError &&
            err.status === 429 &&
            attempt < MAX_RATE_RETRIES
          ) {
            const waitMs = err.retryAfterMs ?? DEFAULT_RATE_WAIT_MS;
            patchFile(file.path, { status: "auditing" });
            setBatchCurrent(
              `${file.path} - rate limited, waiting ${Math.ceil(waitMs / 1000)}s`,
            );
            await sleep(waitMs);
            continue;
          }

          const message = err?.message || "Audit failed.";
          patchFile(file.path, { status: "error", error: message });
          if (FATAL_FOR_BATCH.test(message)) {
            setBatchStop(
              `Stopped after ${completed} file${completed === 1 ? "" : "s"}: ${message}`,
            );
            break batch;
          }
          // Non-fatal (a single oversized or malformed file, or retries spent):
          // mark it and move on to the next file rather than ending the run.
          break;
        }
      }
    }

    setBatchCurrent(null);
    setIsBatchRunning(false);
  };

  return {
    isAuditing,
    isBatchRunning,
    batchCurrent,
    batchStop,
    setBatchStop,
    spentUsd,
    resetSpend,
    runAudit,
    runBatchAudit,
  };
}
