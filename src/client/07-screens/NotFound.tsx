/**
 * ===========================================================================
 *  C7.3  NOT FOUND - the page that says so
 * ===========================================================================
 *
 *  THE BUG THIS FIXES IS INVISIBLE, WHICH IS WHY IT SURVIVED
 *    The server serves index.html for any path it does not recognise, so that
 *    a hard refresh on a client-side route works. Correct for a single-page
 *    app, and it had a side effect nobody had looked at: a typo in the address
 *    bar loaded the full application as though nothing had happened.
 *
 *    Not an error, not a redirect, not a hint. The URL was wrong and the page
 *    looked completely normal, so the only way to notice was to remember what
 *    you had typed.
 *
 *  SO THE CLIENT DECIDES, BECAUSE ONLY THE CLIENT CAN
 *    The server cannot tell a real route from a typo without knowing every
 *    route the interface has - which would mean the route list living in two
 *    places and drifting. The client already knows, so it answers.
 *
 *    /api paths are different and are handled on the server (8.1): a program
 *    calling a mistyped endpoint should get JSON saying so, not a page.
 *
 *  NO ILLUSTRATION, NO JOKE
 *    A 404 is a small failure in the middle of somebody's task. It should say
 *    what happened, offer the way back, and get out of the way.
 */
import { ArrowLeft } from "lucide-react";
import KanaimaMark from "../09-brand/KanaimaMark";

export default function NotFound({
  path,
  onBack,
}: {
  path: string;
  onBack: () => void;
}) {
  return (
    <div className="min-h-screen bg-ground text-ash font-sans flex items-center justify-center px-6">
      <div className="w-full max-w-md">
        <div className="flex flex-col items-center gap-3 mb-8">
          <KanaimaMark size={44} />
        </div>

        <div className="border border-line bg-surface rounded p-6">
          <div className="font-mono text-[10px] uppercase tracking-[0.28em] text-muted mb-3">
            404 &middot; not found
          </div>

          <h1 className="font-display text-xl text-bone leading-tight mb-3">
            There is nothing at this address
          </h1>

          <p className="text-[14px] leading-relaxed mb-4">
            Sentinel has no page here. The link may be out of date, or the
            address may have a typo in it.
          </p>

          {/* Showing the path back is the difference between "something went
              wrong" and a message somebody can act on. Rendered as text by
              React, never as markup, so a crafted URL cannot inject anything. */}
          <div className="font-mono text-[12px] text-muted bg-raised border border-line-soft rounded px-3 py-2 mb-5 break-all">
            {path}
          </div>

          <button
            onClick={onBack}
            className="flex items-center gap-2 px-4 py-2.5 bg-eyeshine hover:bg-eyeshine-dim text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Sentinel
          </button>
        </div>
      </div>
    </div>
  );
}
