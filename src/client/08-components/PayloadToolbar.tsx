/**
 * ===========================================================================
 *  C8.3  PAYLOAD TOOLBAR - the tab bar, and the buttons that spend money
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The three input tabs, and - on the payload tab - Files, Folder, Clear,
 *    Audit all, and Run Audit.
 *
 *  WHY "Audit all (N)" SHOWS A NUMBER
 *    N is how many files the remaining run budget actually covers, not how
 *    many are pending. A button that says "Audit all (40)" and then stops at
 *    12 has lied to the user. The count comes from the same arithmetic the
 *    batch runner uses (C4.3), so the two cannot disagree.
 *
 *  WHY THE TOOLTIP CHANGES BY ROLE
 *    Operators get the projected dollar cost. Everyone else gets a file count,
 *    because cost is operating detail a public demo should not publish.
 *
 *  THE HIDDEN FILE INPUTS
 *    <input type="file"> cannot be styled, so the real inputs are hidden and
 *    the visible buttons click them. `webkitdirectory` is what turns the
 *    second one into a folder picker - non-standard, but supported everywhere
 *    that matters.
 */
import { Code, Cpu, Files, Globe, Loader2, ShieldAlert, Trash2, Upload } from "lucide-react";
import { formatUsd } from "../../lib/estimate";

type Tab = "payload" | "url" | "device";

interface Props {
  tab: Tab;
  setActiveTab: (t: Tab) => void;
  /** Kept for the tab set's shape; the terminal now lives behind the shield. */
  cliAvailable: boolean;

  fileInputRef: React.RefObject<HTMLInputElement>;
  folderInputRef: React.RefObject<HTMLInputElement>;
  onFileUpload: (e: React.ChangeEvent<HTMLInputElement>) => void;

  hasContent: boolean;
  onClear: () => void;

  pendingCount: number;
  affordable: number;
  showCost: boolean;
  pendingCost: number;
  runBudget: number;

  isAuditing: boolean;
  isBatchRunning: boolean;
  canRunSingle: boolean;
  onRunAudit: () => void;
  onRunBatch: () => void;
}

const TAB = "flex items-center gap-2 px-3 py-1.5 text-xs font-mono uppercase tracking-widest rounded transition-colors";
const BTN = "flex items-center gap-2 px-3 py-2 bg-raised hover:bg-raised text-ash font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-line";

export default function PayloadToolbar(p: Props) {
  const tabClass = (t: Tab) =>
    `${TAB} ${p.tab === t ? "bg-raised text-bone shadow-sm" : "text-muted hover:text-ash"}`;

  const batchTitle =
    p.affordable === 0
      ? `The ${formatUsd(p.runBudget)} run budget is used up`
      : p.showCost
        ? `Audit ${p.affordable} file${p.affordable === 1 ? "" : "s"} - about ${formatUsd(p.pendingCost)}`
        : `Audit ${p.affordable} file${p.affordable === 1 ? "" : "s"}`;

  return (
    <div className="flex items-center justify-between flex-wrap gap-3">
      <div className="flex items-center gap-1 bg-surface p-1 rounded-lg border border-line">
        <button onClick={() => p.setActiveTab("payload")} className={tabClass("payload")}>
          <Code className="w-4 h-4" />
          Target Payload
        </button>
        <button onClick={() => p.setActiveTab("url")} className={tabClass("url")}>
          <Globe className="w-4 h-4" />
          URL Scan
        </button>
        <button onClick={() => p.setActiveTab("device")} className={tabClass("device")}>
          <Cpu className="w-4 h-4" />
          Device
        </button>
      </div>

      {p.tab === "payload" && (
        <div className="flex items-center gap-2">
          <input
            type="file"
            multiple
            className="hidden"
            ref={p.fileInputRef}
            onChange={p.onFileUpload}
          />
          <input
            type="file"
            multiple
            className="hidden"
            ref={p.folderInputRef}
            onChange={p.onFileUpload}
            {...{ webkitdirectory: "" }}
          />

          <button onClick={() => p.fileInputRef.current?.click()} className={BTN}>
            <Upload className="w-4 h-4" />
            <span className="hidden sm:inline-block">Files</span>
          </button>
          <button onClick={() => p.folderInputRef.current?.click()} className={BTN}>
            <Upload className="w-4 h-4" />
            <span className="hidden sm:inline-block">Folder</span>
          </button>

          {p.hasContent && (
            <button
              onClick={p.onClear}
              title="Clear loaded files and payload"
              className="flex items-center gap-2 px-3 py-2 bg-raised hover:bg-[var(--color-gravity-0-bg)] text-ash hover:text-[var(--color-gravity-0)] font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-line hover:border-[var(--color-gravity-0)]/30"
            >
              <Trash2 className="w-4 h-4" />
              <span className="hidden sm:inline-block">Clear</span>
            </button>
          )}

          {p.pendingCount > 0 && (
            <button
              onClick={p.onRunBatch}
              disabled={p.isAuditing || p.isBatchRunning || p.affordable === 0}
              title={batchTitle}
              className="flex items-center gap-2 px-4 py-2 bg-raised hover:bg-raised disabled:opacity-40 disabled:hover:bg-raised text-bone font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors border border-line"
            >
              {p.isBatchRunning ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Auditing...
                </>
              ) : (
                <>
                  <Files className="w-4 h-4" />
                  Audit all ({p.affordable})
                </>
              )}
            </button>
          )}

          <button
            onClick={p.onRunAudit}
            disabled={p.isAuditing || p.isBatchRunning || !p.canRunSingle}
            style={
              p.isAuditing || p.isBatchRunning || !p.canRunSingle
                ? undefined
                : {
                    clipPath:
                      "polygon(0 0, calc(100% - 8px) 0, 100% 8px, 100% 100%, 8px 100%, 0 calc(100% - 8px))",
                  }
            }
            className="flex items-center gap-2 px-4 py-2 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-mono text-xs uppercase tracking-wider font-bold transition-colors"
          >
            {p.isAuditing ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Scanning...
              </>
            ) : (
              <>
                <ShieldAlert className="w-4 h-4" />
                Run Audit
              </>
            )}
          </button>
        </div>
      )}
    </div>
  );
}
