
import { useState } from "react";
import type { AuditResult, LoadedFile } from "../../types";
import { AuditHttpError, performAudit } from "../../services/auditService";
import { estimateCost, formatUsd, type ModelRate } from "../../lib/estimate";
import type { Editor } from "./useEditor";


const FATAL_FOR_BATCH = /budget|exhausted|daily limit|denied|authoriz|Authentication/i;


const MAX_RATE_RETRIES = 8;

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
  
  pricing: { rate: ModelRate; maxOutputTokens: number; runBudgetUsd: number } | null;
  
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

  
  
  
  const runAudit = async (payload?: string) => {
    const code = payload ?? editor.inputCode;
    if (!code.trim()) return;

    setIsAuditing(true);
    editor.setError(null);
    editor.setAuditResult(null);

    
    const path = payload === undefined ? activePath : null;
    if (path) patchFile(path, { status: "auditing" });

    try {
      const { result, usage } = await performAudit(code, await opts.getCaptchaToken?.());
      editor.setAuditResult(result);
      setSpentUsd((s) => s + usage.costUsd);
      opts.saveToHistory(result, code, path ?? undefined);
      
      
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

      
      
      
      
      for (let attempt = 0; ; attempt++) {
        try {
          
          
          const { result, usage } = await performAudit(
            file.content,
            await opts.getCaptchaToken?.(),
          );
          spent += usage.costUsd;
          setSpentUsd(spent);
          completed++;
          patchFile(file.path, { status: "done", result, error: undefined });
          opts.saveToHistory(result, file.content, file.path);

          
          setActivePath(file.path);
          editor.setInputCode(file.content);
          editor.setAuditResult(result);
          break;
        } catch (err: any) {
          
          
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
