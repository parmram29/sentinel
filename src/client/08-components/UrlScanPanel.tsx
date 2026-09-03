/**
 * ===========================================================================
 *  C8.4  URL SCAN PANEL - fetch a page, then decide what to audit
 * ===========================================================================
 *
 *  THE TWO-STEP FLOW IS THE POINT
 *    Fetch first, audit second, with a box in between for pasting BACKEND
 *    source. A page's HTML and JavaScript only show the client half of an
 *    application, and most interesting findings live on the server side.
 *    Auditing immediately would throw that opportunity away.
 *
 *  "Read-only - like View Source" IS LOAD-BEARING COPY
 *    A tool that fetches a URL you typed should say plainly that it only
 *    reads. Users are right to wonder, and an unanswered question about what a
 *    security tool does to a target is a bad thing to leave lying around.
 */
import { Globe, Loader2, ShieldAlert, X } from "lucide-react";
import type { UrlFetchResult } from "../06-tools/useUrlScan";

interface Props {
  urlInput: string;
  setUrlInput: (v: string) => void;
  isFetchingUrl: boolean;
  onFetch: () => void;
  urlFetchResult: UrlFetchResult | null;
  showSourcePrompt: boolean;
  onDismissPrompt: () => void;
  urlSourceCode: string;
  setUrlSourceCode: (v: string) => void;
  onAudit: (includeSource: boolean) => void;
  isAuditing: boolean;
}

export default function UrlScanPanel(p: Props) {
  return (
    <div className="flex-1 flex flex-col gap-3">
      <div className="flex items-center gap-2">
        <div className="flex-1 relative rounded-lg border border-line bg-surface overflow-hidden focus-within:border-eyeshine-dim transition-colors flex items-center px-3">
          <Globe className="w-4 h-4 text-eyeshine shrink-0" />
          <input
            type="url"
            value={p.urlInput}
            onChange={(e) => p.setUrlInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && p.onFetch()}
            placeholder="https://example.com"
            className="w-full py-3 px-2 bg-transparent text-ash font-mono text-sm focus:outline-none"
          />
        </div>
        <button
          onClick={p.onFetch}
          disabled={p.isFetchingUrl || !p.urlInput.trim()}
          className="flex items-center gap-2 px-4 py-3 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors shrink-0"
        >
          {p.isFetchingUrl ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <Globe className="w-4 h-4" />
          )}
          Fetch
        </button>
      </div>

      <p className="text-[11px] font-mono text-muted">
        Fetches public HTML + JavaScript. Read-only - like View Source.
      </p>

      {p.showSourcePrompt && p.urlFetchResult && (
        <div className="flex flex-col gap-3 p-4 rounded-lg border border-line bg-surface">
          <div className="flex items-start justify-between gap-2">
            <div>
              <p className="text-sm font-mono text-bone font-semibold">
                URL fetched - {p.urlFetchResult.scriptCount} script(s) found
              </p>
              <p className="text-xs font-mono text-muted mt-1">
                Want to include source code for a deeper backend analysis?
              </p>
            </div>
            <button
              onClick={p.onDismissPrompt}
              className="text-muted hover:text-ash"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <textarea
            value={p.urlSourceCode}
            onChange={(e) => p.setUrlSourceCode(e.target.value)}
            placeholder="Paste backend source code here (optional)..."
            rows={5}
            className="w-full p-3 bg-ground text-ash font-mono text-xs rounded border border-line focus:border-eyeshine-dim focus:outline-none resize-none"
          />

          <div className="flex items-center gap-2">
            <button
              onClick={() => p.onAudit(true)}
              disabled={p.isAuditing}
              className="flex items-center gap-2 px-4 py-2 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors"
            >
              <ShieldAlert className="w-4 h-4" />
              {p.urlSourceCode.trim() ? "Audit URL + Source" : "Audit URL Only"}
            </button>
            <button
              onClick={() => p.onAudit(false)}
              disabled={p.isAuditing}
              className="px-4 py-2 bg-raised hover:bg-raised text-ash font-mono text-xs uppercase tracking-wider rounded transition-colors"
            >
              Skip
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
