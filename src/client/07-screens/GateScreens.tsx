/**
 * ===========================================================================
 *  C7.1  GATE SCREENS - the three states before the app can render
 * ===========================================================================
 *
 *  WHAT THESE ARE
 *    Full-page states that REPLACE the app rather than appearing inside it.
 *    They live together because they share that property, and because seeing
 *    all three in one file makes the startup sequence obvious:
 *
 *      no client config  ->  explain, and stop            (unrecoverable here)
 *      still loading     ->  spinner                      (transient)
 *      login required    ->  AuthGate                     (handled in App)
 *
 *  WHY ConfigMissingScreen IS SO WORDY
 *    Because this failure used to be a BLANK WHITE PAGE with the cause visible
 *    only in the browser console. The variables are inlined at BUILD time, so
 *    the fix is a rebuild rather than a restart - which is not something anyone
 *    guesses. The screen says it outright, with the commands.
 */
import { AlertTriangle, Loader2 } from "lucide-react";

export function ConfigMissingScreen() {
  return (
    <div className="min-h-screen bg-zinc-950 flex items-center justify-center px-4">
      <div className="max-w-lg rounded-lg border border-amber-500/30 bg-amber-500/5 p-6">
        <h1 className="flex items-center gap-2 font-mono text-sm text-amber-400 mb-3">
          <AlertTriangle className="w-4 h-4" />
          Client configuration missing
        </h1>
        <p className="text-xs text-zinc-400 font-mono leading-relaxed mb-3">
          This build has no <code className="text-zinc-200">VITE_SUPABASE_URL</code> or{" "}
          <code className="text-zinc-200">VITE_SUPABASE_ANON_KEY</code>. They are inlined
          when the bundle is built, so setting them now is not enough - the app has to be
          rebuilt.
        </p>
        <pre className="text-[11px] font-mono bg-zinc-950 border border-zinc-800 rounded p-3 text-zinc-400 overflow-x-auto">
{`# add both to .env, then
npm run build
npm start`}
        </pre>
        <p className="text-[11px] text-zinc-500 font-mono mt-3">
          Run <code className="text-zinc-300">npm run doctor</code> to check the rest of the setup.
        </p>
      </div>
    </div>
  );
}

export function LoadingScreen() {
  return (
    <div className="min-h-screen bg-zinc-950 flex items-center justify-center">
      <Loader2 className="w-8 h-8 text-emerald-500 animate-spin" />
    </div>
  );
}
