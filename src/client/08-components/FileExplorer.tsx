/**
 * ===========================================================================
 *  C8.2  FILE EXPLORER - the uploaded folder, and what auditing it will cost
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The collapsible file list, plus four strips above it that only appear
 *    when they have something to say:
 *
 *      estimator    tokens, cost, spend against budget    (operators only)
 *      budget warn  "covers 12 of 40 files"               (when short)
 *      oversized    files too big to audit at all
 *      batch stop   why an Audit All run halted early
 *
 *  WHY EACH ROW SHOWS A STATUS ICON
 *    The list doubles as coverage tracking. At a glance: what is audited, what
 *    is clean, what has findings, what failed, what is too big. That is only
 *    possible because findings are stored PER FILE (C3.2) rather than in one
 *    shared result.
 *
 *  THE COST FIELDS ARE CONDITIONAL, NOT MISSING
 *    Non-operators get a plain file count. `showCost` guards every price,
 *    token count and model name, because a public demo should not publish
 *    what it costs its owner to run.
 */
import {
  AlertTriangle,
  CheckCircle,
  ChevronDown,
  ChevronRight,
  FileText,
  Files,
  Loader2,
  X,
} from "lucide-react";
import type { LoadedFile } from "../../types";
import {
  estimateCost,
  estimateInputTokens,
  formatTokens,
  formatUsd,
  type ModelRate,
} from "../../lib/estimate";

interface Props {
  files: LoadedFile[];
  activePath: string | null;
  skippedCount: number;
  showFileList: boolean;
  onToggleList: () => void;
  onOpen: (path: string) => void;
  onRemove: (path: string) => void;
  isOversized: (f: LoadedFile) => boolean;
  batchCurrent: string | null;
  batchStop: string | null;
  onDismissBatchStop: () => void;

  maxPayload: number;
  publicDemo: boolean;

  // Cost preview (C4.3)
  showCost: boolean;
  rate: ModelRate;
  maxOut: number;
  pending: LoadedFile[];
  oversized: LoadedFile[];
  pendingTokens: number;
  pendingCost: number;
  budgetLeft: number;
  affordable: number;
  spentUsd: number;
  runBudget: number;
  ladderLabel?: string;
}

export default function FileExplorer(p: Props) {
  if (p.files.length === 0) return null;

  const auditedCount = p.files.filter((f) => f.status === "done").length;

  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 overflow-hidden shrink-0">
      {/* ---- header: counts, and the collapse toggle ---- */}
      <button
        onClick={p.onToggleList}
        className="w-full px-3 py-2 flex items-center justify-between hover:bg-zinc-800/50 transition-colors"
      >
        <span className="flex items-center gap-2 text-[10px] font-mono uppercase tracking-widest text-zinc-400">
          {p.showFileList ? (
            <ChevronDown className="w-3.5 h-3.5" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5" />
          )}
          <Files className="w-3.5 h-3.5" />
          {p.files.length} file{p.files.length === 1 ? "" : "s"}
          <span className="text-emerald-500/70">{auditedCount} audited</span>
          {p.skippedCount > 0 && (
            <span className="text-zinc-600">- {p.skippedCount} skipped</span>
          )}
        </span>
      </button>

      {/* ---- estimator: the budget, visible before committing to it ---- */}
      <div className="px-3 py-2 border-t border-zinc-800 bg-zinc-950/50 flex items-center gap-x-4 gap-y-1 flex-wrap text-[10px] font-mono">
        <span className="text-zinc-500">
          {p.pending.length} pending
          {p.showCost && <> | ~{formatTokens(p.pendingTokens)} tokens in</>}
        </span>
        {p.showCost && (
          <>
            <span className="text-zinc-400">
              est.{" "}
              <span className={p.pendingCost > p.budgetLeft ? "text-amber-400" : "text-emerald-400"}>
                {formatUsd(p.pendingCost)}
              </span>
            </span>
            <span className="text-zinc-500">
              spent <span className="text-zinc-300">{formatUsd(p.spentUsd)}</span> of{" "}
              {formatUsd(p.runBudget)}
            </span>
            <span
              className="text-zinc-600 ml-auto"
              title="Model ladder picks the cheapest tier that suits each file"
            >
              {p.ladderLabel}
            </span>
          </>
        )}
      </div>

      {/* ---- warnings, each only when it applies ---- */}
      {p.showCost && p.pendingCost > p.budgetLeft && p.pending.length > 0 && (
        <div className="px-3 py-1.5 border-t border-amber-500/20 bg-amber-500/5 text-[10px] font-mono text-amber-400/90">
          Budget covers {p.affordable} of {p.pending.length} files. The rest need a higher
          AUDIT_RUN_BUDGET_USD.
        </div>
      )}

      {p.oversized.length > 0 && (
        <div className="px-3 py-1.5 border-t border-red-500/20 bg-red-500/5 text-[10px] font-mono text-red-400/90">
          {p.oversized.length} file{p.oversized.length === 1 ? " is" : "s are"} over the{" "}
          {p.maxPayload.toLocaleString()} character limit and cannot be audited
          {p.publicDemo ? " in demo mode" : ""}. Split{" "}
          {p.oversized.length === 1 ? "it" : "them"} or raise the limit.
        </div>
      )}

      {p.batchStop && (
        <div className="px-3 py-1.5 border-t border-amber-500/20 bg-amber-500/5 text-[10px] font-mono text-amber-400/90 flex items-start gap-2">
          <AlertTriangle className="w-3 h-3 shrink-0 mt-0.5" />
          <span className="flex-1">{p.batchStop}</span>
          <button
            onClick={p.onDismissBatchStop}
            className="text-amber-400/60 hover:text-amber-300"
          >
            <X className="w-3 h-3" />
          </button>
        </div>
      )}

      {/* ---- the list itself ---- */}
      {p.showFileList && (
        <div className="max-h-52 overflow-y-auto border-t border-zinc-800">
          {p.files.map((f) => {
            const over = p.isOversized(f);
            return (
              <div
                key={f.path}
                onClick={() => p.onOpen(f.path)}
                className={`group flex items-center gap-2 px-3 py-1.5 cursor-pointer border-l-2 transition-colors ${
                  f.path === p.activePath
                    ? "bg-zinc-800/70 border-emerald-500"
                    : "border-transparent hover:bg-zinc-800/40"
                }`}
              >
                <span className="w-3.5 shrink-0 flex items-center justify-center">
                  {f.status === "auditing" ? (
                    <Loader2 className="w-3 h-3 animate-spin text-emerald-500" />
                  ) : over ? (
                    <AlertTriangle className="w-3 h-3 text-red-500" />
                  ) : f.status === "done" ? (
                    f.result?.isSecure ? (
                      <CheckCircle className="w-3 h-3 text-emerald-500" />
                    ) : (
                      <AlertTriangle className="w-3 h-3 text-amber-500" />
                    )
                  ) : f.status === "error" ? (
                    <X className="w-3 h-3 text-red-500" />
                  ) : (
                    <FileText className="w-3 h-3 text-zinc-600" />
                  )}
                </span>

                <span
                  className={`flex-1 truncate font-mono text-[11px] ${
                    over
                      ? "text-red-400/70 line-through"
                      : f.path === p.activePath
                        ? "text-zinc-200"
                        : "text-zinc-400"
                  }`}
                  title={
                    over
                      ? `${f.path} - ${f.content.length.toLocaleString()} chars, over the ${p.maxPayload.toLocaleString()} limit`
                      : p.showCost
                        ? `${f.path} - ~${formatTokens(estimateInputTokens(f.content.length))} tokens, est. ${formatUsd(estimateCost(f.content.length, p.maxOut, p.rate))}`
                        : f.path
                  }
                >
                  {f.path}
                </span>

                {p.batchCurrent === f.path && (
                  <span className="font-mono text-[9px] text-emerald-500 shrink-0">running</span>
                )}

                {f.status === "done" && f.result && (
                  <span
                    className={`font-mono text-[9px] px-1.5 rounded shrink-0 ${
                      f.result.findings.length > 0
                        ? "bg-amber-500/10 text-amber-400"
                        : "bg-emerald-500/10 text-emerald-400"
                    }`}
                  >
                    {f.result.findings.length}
                  </span>
                )}

                <span className="font-mono text-[9px] text-zinc-600 shrink-0 w-14 text-right">
                  {(f.size / 1024).toFixed(1)}kb
                </span>

                <button
                  onClick={(e) => {
                    e.stopPropagation(); // do not also open the file
                    p.onRemove(f.path);
                  }}
                  title="Remove from list"
                  className="opacity-0 group-hover:opacity-100 text-zinc-600 hover:text-red-400 transition-opacity shrink-0"
                >
                  <X className="w-3 h-3" />
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
