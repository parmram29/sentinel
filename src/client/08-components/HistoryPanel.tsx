/**
 * ===========================================================================
 *  C8.7  HISTORY PANEL - past audits, grouped into sessions
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Renders the session groups from C5.1, newest first, with the current
 *    session marked.
 *
 *  WHY GROUPING IS WORTH THE COMPLEXITY
 *    A codebase is usually uploaded in several parts. Ungrouped, that reads as
 *    a dozen unrelated rows and you cannot tell which belong to the run you
 *    are doing right now. Grouped, the same data reads as one continuing
 *    report - which is what a user actually means by "the audit".
 */
import { Clock, FileText, History, RotateCcw, X } from "lucide-react";
import type { HistoryEntry } from "../../types";
import type { SessionGroup } from "../05-history/useAuditHistory";

interface Props {
  sessionGroups: SessionGroup[];
  onLoad: (entry: HistoryEntry) => void;
}

export default function HistoryPanel({ sessionGroups, onLoad }: Props) {
  if (sessionGroups.length === 0)
    return (
      <div className="flex-1 flex flex-col items-center justify-center text-zinc-600 gap-3 min-h-[200px]">
        <History className="w-10 h-10 opacity-20" />
        <p className="font-mono text-sm">No audits yet. Run your first scan.</p>
      </div>
    );

  return (
    <div className="flex flex-col gap-4">
      {sessionGroups.map(({ id, entries, isCurrent }) => {
        const findings = entries.reduce((n, e) => n + e.findingCount, 0);
        return (
          <div key={id} className="flex flex-col gap-2">
            <div className="flex items-center gap-2 px-1">
              <span
                className={`text-[10px] font-mono uppercase tracking-widest ${
                  isCurrent ? "text-emerald-500" : "text-zinc-500"
                }`}
              >
                {isCurrent ? "Current session" : "Earlier session"}
              </span>
              <span className="text-[10px] font-mono text-zinc-600">
                | {entries.length} audit{entries.length === 1 ? "" : "s"} | {findings} finding
                {findings === 1 ? "" : "s"}
              </span>
              <div className="flex-1 h-px bg-zinc-800" />
            </div>

            {entries.map((entry) => (
              <button
                key={entry.id}
                onClick={() => onLoad(entry)}
                className="text-left p-3 rounded-lg border border-zinc-800 hover:border-zinc-600 bg-zinc-950 hover:bg-zinc-900 transition-colors"
              >
                <div className="flex items-start justify-between gap-3 mb-1">
                  <span
                    className={`text-[10px] font-mono uppercase tracking-wider px-1.5 py-0.5 rounded border ${
                      entry.isSecure
                        ? "text-emerald-400 bg-emerald-500/10 border-emerald-500/20"
                        : "text-amber-400 bg-amber-500/10 border-amber-500/20"
                    }`}
                  >
                    {entry.isSecure
                      ? "Secure"
                      : `${entry.findingCount} finding${entry.findingCount !== 1 ? "s" : ""}`}
                  </span>
                  <span className="text-[10px] font-mono text-zinc-600 flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    {new Date(entry.timestamp).toLocaleString()}
                  </span>
                </div>

                {entry.filePath && (
                  <p className="text-[11px] text-emerald-500/70 font-mono truncate flex items-center gap-1">
                    <FileText className="w-3 h-3 shrink-0" />
                    {entry.filePath}
                  </p>
                )}
                <p className="text-xs text-zinc-400 font-mono truncate">{entry.inputSummary}</p>
                <p className="text-[10px] text-zinc-600 font-mono mt-1">
                  {entry.complianceStatus}
                </p>
              </button>
            ))}
          </div>
        );
      })}
    </div>
  );
}

/** The two buttons in the panel's toolbar. Kept here so they travel with it. */
export function HistoryActions({
  onNewSession,
  onClear,
}: {
  onNewSession: () => void;
  onClear: () => void;
}) {
  return (
    <>
      <button
        onClick={onNewSession}
        title="Start a new session - later audits are grouped separately"
        className="flex items-center gap-1.5 px-3 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-400 hover:text-zinc-200 font-mono text-xs rounded border border-zinc-700 transition-colors"
      >
        <RotateCcw className="w-3.5 h-3.5" />
        New session
      </button>
      <button
        onClick={onClear}
        className="flex items-center gap-1.5 px-3 py-2 bg-zinc-800 hover:bg-red-900/30 text-zinc-400 hover:text-red-400 font-mono text-xs rounded border border-zinc-700 hover:border-red-500/30 transition-colors"
      >
        <X className="w-3.5 h-3.5" />
        Clear
      </button>
    </>
  );
}
