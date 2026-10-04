
import React, { useState } from "react";
import { Loader2, AlertTriangle } from "lucide-react";
import KanaimaMark from "../client/09-brand/KanaimaMark";
import { signIn, signUp } from "../lib/auth-client";
import { useRuntimeConfig } from "../client/01-config/runtime";
import { useCaptcha } from "../client/02-session/useCaptcha";

interface AuthGateProps {
  onAuth: () => void;

  onCancel?: () => void;
}

export default function AuthGate({ onAuth, onCancel }: AuthGateProps) {
  const [mode, setMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  
  
  
  
  const runtime = useRuntimeConfig(null);
  const captcha = useCaptcha(runtime?.captcha?.siteKey);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setError(null);

    try {



      const token = await captcha.execute();
      if (mode === "signup") {
        await signUp(email, password, token);
      } else {
        await signIn(email, password, token);
      }
      onAuth();
    } catch (err) {
      
      
      setError(err instanceof Error ? err.message : mode === "signup" ? "Sign up failed." : "Sign in failed.");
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
          <div className="flex items-center justify-between mb-6">
            <h2 className="text-xs font-mono uppercase tracking-widest text-ash">
              {mode === "signup" ? "Create Account" : "Operator Login"}
            </h2>
            <button
              type="button"
              onClick={() => {
                setMode((m) => (m === "login" ? "signup" : "login"));
                setError(null);
              }}
              className="text-[10px] font-mono uppercase tracking-wider text-eyeshine-dim hover:text-eyeshine transition-colors"
            >
              {mode === "signup" ? "Have an account? Log in" : "New here? Sign up"}
            </button>
          </div>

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
                minLength={mode === "signup" ? 12 : undefined}
                className="w-full px-3 py-2.5 bg-ground border border-line rounded font-mono text-sm text-bone focus:outline-none focus:border-eyeshine-dim"
                placeholder="********"
              />
              {mode === "signup" && (
                <p className="text-[10px] font-mono text-muted">
                  At least 12 characters - a long ordinary phrase beats a short complicated one.
                </p>
              )}
            </div>

            {error && (
              <div className="flex items-start gap-2 p-3 rounded border border-[var(--color-gravity-0)]/20 bg-[var(--color-gravity-0)]/10 text-[var(--color-gravity-0)] text-xs font-mono">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                {error}
              </div>
            )}

            {}
            {captcha.required && <div ref={captcha.containerRef} className="flex justify-center" />}

            <button
              type="submit"
              disabled={isLoading}
              className="flex items-center justify-center gap-2 px-4 py-2.5 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors"
            >
              {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
              {mode === "signup" ? "Create account" : "Login"}
            </button>
          </form>

          <div className="mt-4 pt-4 border-t border-line text-center">
            <p className="text-[11px] font-mono text-muted leading-relaxed">
              {mode === "signup"
                ? "New accounts start as a reviewer. Full operator access (command execution, larger audits) is granted separately."
                : "No account yet? Click \"Sign up\" above - it only takes a few seconds."}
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
