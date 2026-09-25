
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
    
    console.error("[Sentinel] Render error:", error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;

    return (
      <div className="min-h-screen bg-ground flex items-center justify-center px-4">
        <div className="max-w-lg rounded-lg border border-[var(--color-gravity-0)]/30 bg-[var(--color-gravity-0-bg)] p-6">
          <h1 className="flex items-center gap-2 font-mono text-sm text-[var(--color-gravity-0)] mb-3">
            <AlertTriangle className="w-4 h-4" />
            Something broke while rendering
          </h1>

          <p className="text-xs text-ash font-mono leading-relaxed mb-3">
            The interface failed to draw. This is a bug in Sentinel, not
            something you did wrong - and it is worth reporting with the message
            below.
          </p>

          <pre className="text-[11px] font-mono bg-ground border border-line rounded p-3 text-[var(--color-gravity-0)] overflow-x-auto whitespace-pre-wrap">
            {error.message || String(error)}
          </pre>

          <p className="text-[11px] text-muted font-mono mt-3 leading-relaxed">
            If this says something is <em>not a function</em> or{" "}
            <em>undefined</em>, your browser may be missing an API the app uses.
            Try a different browser to confirm, then report which one failed.
          </p>

          <button
            onClick={() => window.location.reload()}
            className="mt-4 px-3 py-2 bg-raised hover:bg-raised text-ash font-mono text-xs uppercase tracking-wider rounded border border-line transition-colors"
          >
            Reload
          </button>
        </div>
      </div>
    );
  }
}
