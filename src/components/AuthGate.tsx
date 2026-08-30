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
import { Shield, Loader2, AlertTriangle } from "lucide-react";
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
    <div className="min-h-screen bg-zinc-950 text-zinc-300 font-sans flex flex-col items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-3 mb-8 justify-center">
          <Shield className="w-7 h-7 text-emerald-500" />
          <h1 className="font-mono text-xl font-medium text-zinc-100 tracking-tight">
            Sentinel Lite
          </h1>
          <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase tracking-wider bg-zinc-800 text-zinc-400 border border-zinc-700">
            v2.1.0-RT
          </span>
        </div>

        <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-6">
          <h2 className="text-xs font-mono uppercase tracking-widest text-zinc-400 mb-6">
            Operator Login
          </h2>

          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <label className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                Email
              </label>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                className="w-full px-3 py-2.5 bg-zinc-950 border border-zinc-800 rounded font-mono text-sm text-zinc-200 focus:outline-none focus:border-emerald-500/50"
                placeholder="operator@domain.com"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <label className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                Password
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full px-3 py-2.5 bg-zinc-950 border border-zinc-800 rounded font-mono text-sm text-zinc-200 focus:outline-none focus:border-emerald-500/50"
                placeholder="********"
              />
            </div>

            {error && (
              <div className="flex items-start gap-2 p-3 rounded border border-red-500/20 bg-red-500/10 text-red-400 text-xs font-mono">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={isLoading}
              className="flex items-center justify-center gap-2 px-4 py-2.5 bg-emerald-500 hover:bg-emerald-400 disabled:bg-zinc-800 disabled:text-zinc-500 text-zinc-950 font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors"
            >
              {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
              Login
            </button>
          </form>

          <div className="mt-4 pt-4 border-t border-zinc-800 text-center">
            <p className="text-[11px] font-mono text-zinc-500 leading-relaxed">
              Accounts are created by the instance operator. There is no
              self-registration.
            </p>
          </div>
        </div>

        {onCancel && (
          <button
            onClick={onCancel}
            className="w-full mt-4 text-[11px] font-mono text-zinc-500 hover:text-zinc-300 transition-colors"
          >
            {"<- Back to the demo"}
          </button>
        )}

        <p className="text-center text-[10px] font-mono text-zinc-600 mt-4">
          argon2id + server-side sessions | Sentinel Lite
        </p>
      </div>
    </div>
  );
}
