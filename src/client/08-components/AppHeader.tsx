/**
 * ===========================================================================
 *  C8.1  APP HEADER - identity, status, and the two mode switches
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    The top bar: logo, build badges, who is signed in, the History toggle,
 *    and sign in / log out.
 *
 *  THE SHIELD IS COSMETIC - AND THIS MATTERS
 *    Clicking it toggles a "dev mode" panel. That is a UI convenience and
 *    NOTHING ELSE. Anything checked in a browser is public: a user can toggle
 *    it from the console, and the bundle is readable by anyone.
 *
 *    So it must never gate data or privileged actions. Every real decision is
 *    made server-side (server sections 5.2 and 7.5) - the UI only hides what
 *    the server would refuse anyway, so a visitor sees a coherent app rather
 *    than buttons that error.
 *
 *    This project already shipped one bug of exactly this shape: a passphrase
 *    named VITE_DEV_PASSPHRASE, which the build inlined into the public
 *    bundle. "We require a password" and "the password is secret" are
 *    different claims.
 */
import { History, Lock, LogOut, Shield, ShieldAlert } from "lucide-react";

interface Props {
  isDevMode: boolean;
  onToggleDevMode: () => void;
  isDemoVisitor: boolean;
  userEmail?: string;
  historyCount: number;
  rightView: "report" | "history";
  onToggleHistory: () => void;
  onSignIn: () => void;
  onLogout: () => void;
}

const BADGE =
  "flex items-center gap-1.5 px-2.5 py-1.5 rounded border font-mono text-[10px] uppercase tracking-wider transition-colors";

export default function AppHeader({
  isDevMode,
  onToggleDevMode,
  isDemoVisitor,
  userEmail,
  historyCount,
  rightView,
  onToggleHistory,
  onSignIn,
  onLogout,
}: Props) {
  return (
    <header className="border-b border-zinc-800 bg-zinc-900/50 backdrop-blur-sm sticky top-0 z-10 shrink-0">
      <div className="max-w-7xl mx-auto px-4 h-16 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Shield
            className={`w-6 h-6 transition-colors cursor-pointer ${isDevMode ? "text-purple-500" : "text-emerald-500"}`}
            onClick={onToggleDevMode}
          />
          <h1 className="font-mono text-lg font-medium text-zinc-100 tracking-tight">
            Sentinel Lite
          </h1>
          <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase tracking-wider bg-zinc-800 text-zinc-400 border border-zinc-700 hidden sm:inline-block">
            v2.1.0-RT
          </span>
        </div>

        <div className="flex items-center gap-3 text-xs font-mono text-zinc-500">
          <div className="hidden md:flex items-center gap-1.5">
            <span>🐬</span>
            <span className="font-mono text-[10px]">DSC-7</span>
          </div>
          <div className="hidden md:flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5" />
            <span>BUILD-447</span>
          </div>
          <div className="hidden md:flex items-center gap-1.5 text-emerald-500/80 border-l border-zinc-700 pl-3">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>Anomaly Detection Active</span>
          </div>
          <span className="hidden md:inline text-zinc-600 font-mono text-[10px] border-l border-zinc-700 pl-3">
            {isDemoVisitor ? "Public demo" : userEmail}
          </span>

          <button
            onClick={onToggleHistory}
            className={`${BADGE} ${
              rightView === "history"
                ? "bg-zinc-700 border-zinc-600 text-zinc-200"
                : "bg-zinc-900 border-zinc-700 text-zinc-500 hover:text-zinc-300"
            }`}
          >
            <History className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">History</span>
            {historyCount > 0 && (
              <span className="bg-emerald-500/20 text-emerald-400 px-1 rounded text-[9px]">
                {historyCount}
              </span>
            )}
          </button>

          {isDemoVisitor ? (
            <button
              onClick={onSignIn}
              className={`${BADGE} bg-zinc-900 border-zinc-700 text-zinc-500 hover:text-emerald-400 hover:border-emerald-500/30`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign in</span>
            </button>
          ) : (
            <button
              onClick={onLogout}
              className={`${BADGE} bg-zinc-900 border-zinc-700 text-zinc-500 hover:text-red-400 hover:border-red-500/30`}
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Logout</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
