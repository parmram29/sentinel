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
      <div className="flex-1 flex flex-col items-center justify-center text-muted gap-3 min-h-[200px]">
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
                  isCurrent ? "text-eyeshine" : "text-muted"
                }`}
              >
                {isCurrent ? "Current session" : "Earlier session"}
              </span>
              <span className="text-[10px] font-mono text-muted">
                | {entries.length} audit{entries.length === 1 ? "" : "s"} | {findings} finding
                {findings === 1 ? "" : "s"}
              </span>
              <div className="flex-1 h-px bg-raised" />
            </div>

            {entries.map((entry) => (
              <button
                key={entry.id}
                onClick={() => onLoad(entry)}
                className="text-left p-3 rounded-lg border border-line hover:border-line bg-ground hover:bg-surface transition-colors"
              >
                <div className="flex items-start justify-between gap-3 mb-1">
                  <span
                    className={`text-[10px] font-mono uppercase tracking-wider px-1.5 py-0.5 rounded border ${
                      entry.isSecure
                        ? "text-eyeshine bg-eyeshine/10 border-eyeshine-dim"
                        : "text-[var(--color-gravity-2)] bg-[var(--color-gravity-2)]/10 border-[var(--color-gravity-2)]/20"
                    }`}
                  >
                    {entry.isSecure
                      ? "Secure"
                      : `${entry.findingCount} finding${entry.findingCount !== 1 ? "s" : ""}`}
                  </span>
                  <span className="text-[10px] font-mono text-muted flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    {new Date(entry.timestamp).toLocaleString()}
                  </span>
                </div>

                {entry.filePath && (
                  <p className="text-[11px] text-eyeshine font-mono truncate flex items-center gap-1">
                    <FileText className="w-3 h-3 shrink-0" />
                    {entry.filePath}
                  </p>
                )}
                <p className="text-xs text-ash font-mono truncate">{entry.inputSummary}</p>
                <p className="text-[10px] text-muted font-mono mt-1">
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
        className="flex items-center gap-1.5 px-3 py-2 bg-raised hover:bg-raised text-ash hover:text-bone font-mono text-xs rounded border border-line transition-colors"
      >
        <RotateCcw className="w-3.5 h-3.5" />
        New session
      </button>
      <button
        onClick={onClear}
        className="flex items-center gap-1.5 px-3 py-2 bg-raised hover:bg-[var(--color-gravity-0-bg)] text-ash hover:text-[var(--color-gravity-0)] font-mono text-xs rounded border border-line hover:border-[var(--color-gravity-0)]/30 transition-colors"
      >
        <X className="w-3.5 h-3.5" />
        Clear
      </button>
    </>
  );
}
