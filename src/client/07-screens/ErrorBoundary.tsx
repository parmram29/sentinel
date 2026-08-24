/**
 * ===========================================================================
 *  C7.2  ERROR BOUNDARY - never show a blank page again
 * ===========================================================================
 *
 *  WHY THIS EXISTS
 *    When a React component throws during render, React does not show a
 *    partial page. It unmounts the ENTIRE tree, leaving a blank white page and
 *    an error visible only in a console nobody has open.
 *
 *    This app has now produced that failure twice, from two unrelated causes:
 *
 *      1. Missing VITE_ variables made a module throw at import time.
 *      2. `crypto.randomUUID()` threw in Safari - which does not reliably
 *         treat http://localhost as a secure context - while working fine in
 *         Chrome. Same code, same server, same bundle, blank in one browser.
 *
 *    Both were fixed at the source. This is the net underneath: whatever
 *    throws next, the user gets a page that says something instead of nothing.
 *
 *  WHY IT IS A CLASS COMPONENT
 *    Not nostalgia - React has no hook equivalent. componentDidCatch and
 *    getDerivedStateFromError only exist on classes, so an error boundary is
 *    the one thing that still has to be written this way.
 *
 *  WHAT IT DELIBERATELY DOES NOT DO
 *    Catch errors in event handlers, timeouts, or async code. React boundaries
 *    only cover rendering, lifecycle, and constructors. A failed audit is
 *    handled where it happens (C4.2), not here.
 */
import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
}

export default class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // Still log it - the console remains the best place for a stack trace.
    console.error("[Sentinel] Render error:", error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;

    return (
      <div className="min-h-screen bg-zinc-950 flex items-center justify-center px-4">
        <div className="max-w-lg rounded-lg border border-red-500/30 bg-red-500/5 p-6">
          <h1 className="flex items-center gap-2 font-mono text-sm text-red-400 mb-3">
            <AlertTriangle className="w-4 h-4" />
            Something broke while rendering
          </h1>

          <p className="text-xs text-zinc-400 font-mono leading-relaxed mb-3">
            The interface failed to draw. This is a bug in Sentinel, not
            something you did wrong - and it is worth reporting with the message
            below.
          </p>

          <pre className="text-[11px] font-mono bg-zinc-950 border border-zinc-800 rounded p-3 text-red-300 overflow-x-auto whitespace-pre-wrap">
            {error.message || String(error)}
          </pre>

          <p className="text-[11px] text-zinc-500 font-mono mt-3 leading-relaxed">
            If this says something is <em>not a function</em> or{" "}
            <em>undefined</em>, your browser may be missing an API the app uses.
            Try a different browser to confirm, then report which one failed.
          </p>

          <button
            onClick={() => window.location.reload()}
            className="mt-4 px-3 py-2 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 font-mono text-xs uppercase tracking-wider rounded border border-zinc-700 transition-colors"
          >
            Reload
          </button>
        </div>
      </div>
    );
  }
}
