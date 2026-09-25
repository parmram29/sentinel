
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
  
  workspace: {
    files: LoadedFile[];
    activePath: string | null;
    skippedCount: number;
    isOversized: (f: LoadedFile) => boolean;
    onOpen: (path: string) => void;
    onRemove: (path: string) => void;
  };

  
  run: {
    current: string | null;
    stopReason: string | null;
    onDismissStop: () => void;
  };

  
  cost: {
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
  } | null;

  
  limits: { maxPayload: number; publicDemo: boolean };

  expanded: boolean;
  onToggleExpanded: () => void;
}

export default function FileExplorer({
  workspace,
  run,
  cost,
  limits,
  expanded,
  onToggleExpanded,
}: Props) {
  const { files, activePath, skippedCount, isOversized } = workspace;
  if (files.length === 0) return null;

  const auditedCount = files.filter((f) => f.status === "done").length;
  
  const showCost = cost !== null;
  const pendingList = cost?.pending ?? files.filter((f) => f.status !== "done" && !isOversized(f));
  const oversizedList = cost?.oversized ?? files.filter(isOversized);

  return (
    <div className="rounded-lg border border-line bg-surface overflow-hidden shrink-0">
      {}
      <button
        onClick={onToggleExpanded}
        className="w-full px-3 py-2 flex items-center justify-between hover:bg-raised transition-colors"
      >
        <span className="flex items-center gap-2 text-[10px] font-mono uppercase tracking-widest text-ash">
          {expanded ? (
            <ChevronDown className="w-3.5 h-3.5" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5" />
          )}
          <Files className="w-3.5 h-3.5" />
          {files.length} file{files.length === 1 ? "" : "s"}
          <span className="text-eyeshine">{auditedCount} audited</span>
          {skippedCount > 0 && (
            <span className="text-muted">- {skippedCount} skipped</span>
          )}
        </span>
      </button>

      {}
      <div className="px-3 py-2 border-t border-line bg-ground/50 flex items-center gap-x-4 gap-y-1 flex-wrap text-[10px] font-mono">
        <span className="text-muted">
          {pendingList.length} pending
          {showCost && <> | ~{formatTokens(cost!.pendingTokens)} tokens in</>}
        </span>
        {showCost && (
          <>
            <span className="text-ash">
              est.{" "}
              <span className={cost!.pendingCost > cost!.budgetLeft ? "text-[var(--color-gravity-2)]" : "text-eyeshine"}>
                {formatUsd(cost!.pendingCost)}
              </span>
            </span>
            <span className="text-muted">
              spent <span className="text-ash">{formatUsd(cost!.spentUsd)}</span> of{" "}
              {formatUsd(cost!.runBudget)}
            </span>
            <span
              className="text-muted ml-auto"
              title="Model ladder picks the cheapest tier that suits each file"
            >
              {cost!.ladderLabel}
            </span>
          </>
        )}
      </div>

      {}
      {showCost && cost!.pendingCost > cost!.budgetLeft && pendingList.length > 0 && (
        <div className="px-3 py-1.5 border-t border-[var(--color-gravity-2)]/20 bg-[var(--color-gravity-2)]/10 text-[10px] font-mono text-[var(--color-gravity-2)]/90">
          Budget covers {cost!.affordable} of {pendingList.length} files. The rest need a higher
          AUDIT_RUN_BUDGET_USD.
        </div>
      )}

      {oversizedList.length > 0 && (
        <div className="px-3 py-1.5 border-t border-[var(--color-gravity-0)]/20 bg-[var(--color-gravity-0-bg)] text-[10px] font-mono text-[var(--color-gravity-0)]/90">
          {oversizedList.length} file{oversizedList.length === 1 ? " is" : "s are"} over the{" "}
          {limits.maxPayload.toLocaleString()} character limit and cannot be audited
          {limits.publicDemo ? " in demo mode" : ""}. Split{" "}
          {oversizedList.length === 1 ? "it" : "them"} or raise the limit.
        </div>
      )}

      {run.stopReason && (
        <div className="px-3 py-1.5 border-t border-[var(--color-gravity-2)]/20 bg-[var(--color-gravity-2)]/10 text-[10px] font-mono text-[var(--color-gravity-2)]/90 flex items-start gap-2">
          <AlertTriangle className="w-3 h-3 shrink-0 mt-0.5" />
          <span className="flex-1">{run.stopReason}</span>
          <button
            onClick={run.onDismissStop}
            className="text-[var(--color-gravity-2)]/60 hover:text-[var(--color-gravity-2)]"
          >
            <X className="w-3 h-3" />
          </button>
        </div>
      )}

      {}
      {expanded && (
        <div className="max-h-52 overflow-y-auto border-t border-line">
          {files.map((f) => {
            const over = isOversized(f);
            return (
              
              
              
              
              
              <button
                key={f.path}
                type="button"
                onClick={() => workspace.onOpen(f.path)}
                aria-current={f.path === activePath ? "true" : undefined}
                className={`group w-full text-left flex items-center gap-2 px-3 py-1.5 cursor-pointer border-l-2 transition-colors ${
                  f.path === activePath
                    ? "bg-raised/70 border-eyeshine"
                    : "border-transparent hover:bg-raised/40"
                }`}
              >
                <span className="w-3.5 shrink-0 flex items-center justify-center">
                  {f.status === "auditing" ? (
                    <Loader2 className="w-3 h-3 animate-spin text-eyeshine" />
                  ) : over ? (
                    <AlertTriangle className="w-3 h-3 text-[var(--color-gravity-0)]" />
                  ) : f.status === "done" ? (
                    f.result?.isSecure ? (
                      <CheckCircle className="w-3 h-3 text-eyeshine" />
                    ) : (
                      <AlertTriangle className="w-3 h-3 text-[var(--color-gravity-2)]" />
                    )
                  ) : f.status === "error" ? (
                    <X className="w-3 h-3 text-[var(--color-gravity-0)]" />
                  ) : (
                    <FileText className="w-3 h-3 text-muted" />
                  )}
                </span>

                <span
                  className={`flex-1 truncate font-mono text-[11px] ${
                    over
                      ? "text-[var(--color-gravity-0)]/70 line-through"
                      : f.path === activePath
                        ? "text-bone"
                        : "text-ash"
                  }`}
                  title={
                    over
                      ? `${f.path} - ${f.content.length.toLocaleString()} chars, over the ${limits.maxPayload.toLocaleString()} limit`
                      : showCost
                        ? `${f.path} - ~${formatTokens(estimateInputTokens(f.content.length))} tokens, est. ${formatUsd(estimateCost(f.content.length, cost!.maxOut, cost!.rate))}`
                        : f.path
                  }
                >
                  {f.path}
                </span>

                {run.current === f.path && (
                  <span className="font-mono text-[9px] text-eyeshine shrink-0">running</span>
                )}

                {f.status === "done" && f.result && (
                  <span
                    className={`font-mono text-[9px] px-1.5 rounded shrink-0 ${
                      f.result.findings.length > 0
                        ? "bg-[var(--color-gravity-2)]/10 text-[var(--color-gravity-2)]"
                        : "bg-eyeshine/10 text-eyeshine"
                    }`}
                  >
                    {f.result.findings.length}
                  </span>
                )}

                <span className="font-mono text-[9px] text-muted shrink-0 w-14 text-right">
                  {(f.size / 1024).toFixed(1)}kb
                </span>

                <span
                  role="button"
                  tabIndex={0}
                  aria-label={`Remove ${f.path}`}
                  title="Remove from list"
                  onClick={(e) => {
                    e.stopPropagation(); 
                    workspace.onRemove(f.path);
                  }}
                  onKeyDown={(e) => {
                    if (e.key !== "Enter" && e.key !== " ") return;
                    e.preventDefault();
                    e.stopPropagation();
                    workspace.onRemove(f.path);
                  }}
                  className="opacity-0 group-hover:opacity-100 focus:opacity-100 text-muted hover:text-[var(--color-gravity-0)] transition-opacity shrink-0"
                >
                  <X className="w-3 h-3" />
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
