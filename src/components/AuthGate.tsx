/**
 * ===========================================================================
 *  AUTH GATE - the sign-in screen
 * ===========================================================================
 *
 *  WHAT CHANGED, AND WHY THE SIGN-UP TAB IS GONE
 *    This used to offer "Don't have access? Sign up", backed by
 *    supabase.auth.signUp, which was open to the internet by default.
 *    Combined with the code treating any valid session as full operator
 *    access, that was a complete remote code execution path reachable by a
 *    stranger clicking a link on this very screen.
 *
 *    Removing the tab is not cosmetic. Accounts are created by an operator
 *    with shell access to the host:
 *
 *        npm run analyst -- --create you@example.com --duty operator
 *
 *    Whoever runs that already has the machine, so there is nothing left to
 *    escalate to.
 *
 *  NO TOKEN IS HANDLED HERE
 *    signIn() returns an identity, not a credential. The session arrives as
 *    an HttpOnly cookie the browser stores and this code cannot read. See
 *    src/lib/auth-client.ts.
 */
import React, { useState } from "react";
import { Loader2, AlertTriangle } from "lucide-react";
import KanaimaMark from "../client/09-brand/KanaimaMark";
import { signIn } from "../lib/auth-client";

interface AuthGateProps {
  onAuth: () => void;
  /** Provided only when the app is usable without signing in. */
  onCancel?: () => void;
}

export default function AuthGate({ onAuth, onCancel }: AuthGateProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setError(null);

    try {
      await signIn(email, password);
      onAuth();
    } catch (err) {
      // The server returns ONE message for a wrong password and a missing
      // account, so this cannot accidentally reveal which it was.
      setError(err instanceof Error ? err.message : "Sign in failed.");
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-ground text-ash font-sans flex flex-col items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <div className="flex flex-col items-center gap-3 mb-8">
          <KanaimaMark size={52} />
          <div className="flex flex-col items-center gap-1">
            <span className="font-display text-[26px] uppercase leading-none tracking-[-0.015em]">
              Kanaima
            </span>
            <span className="font-mono text-[8.5px] uppercase tracking-[0.3em] text-muted">
              on Sentinel
            </span>
          </div>
        </div>

        <div className="rounded-lg border border-line bg-surface p-6">
          <h2 className="text-xs font-mono uppercase tracking-widest text-ash mb-6">
            Operator Login
          </h2>

          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <label className="text-[10px] font-mono uppercase tracking-wider text-muted">
                Email
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="w-full px-3 py-2.5 bg-ground border border-line rounded font-mono text-sm text-bone focus:outline-none focus:border-eyeshine-dim"
                placeholder="operator@domain.com"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <label className="text-[10px] font-mono uppercase tracking-wider text-muted">
                Password
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full px-3 py-2.5 bg-ground border border-line rounded font-mono text-sm text-bone focus:outline-none focus:border-eyeshine-dim"
                placeholder="********"
              />
            </div>

            {error && (
              <div className="flex items-start gap-2 p-3 rounded border border-[var(--color-gravity-0)]/20 bg-[var(--color-gravity-0)]/10 text-[var(--color-gravity-0)] text-xs font-mono">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={isLoading}
              className="flex items-center justify-center gap-2 px-4 py-2.5 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors"
            >
              {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
              Login
            </button>
          </form>

          <div className="mt-4 pt-4 border-t border-line text-center">
            <p className="text-[11px] font-mono text-muted leading-relaxed">
              Accounts are created by the instance operator. There is no
              self-registration.
            </p>
          </div>
        </div>

        {onCancel && (
          <button
            onClick={onCancel}
            className="w-full mt-4 text-[11px] font-mono text-muted hover:text-ash transition-colors"
          >
            {"<- Back to the demo"}
          </button>
        )}

        <p className="text-center text-[10px] font-mono text-muted mt-4">
          argon2id + server-side sessions
        </p>
      </div>
    </div>
  );
}
