/**
 * ===========================================================================
 *  C8.1  APP HEADER - identity, and the two controls that matter
 * ===========================================================================
 *
 *  WHAT WAS REMOVED, AND WHY
 *    The old header carried a dolphin emoji, "DSC-7", "BUILD-447" and
 *    "Anomaly Detection Active". None of them meant anything - they were
 *    decoration dressed as telemetry, which is worse than no telemetry
 *    because a reader has to work out that they are noise before ignoring
 *    them.
 *
 *    What is left: who you are, where you are, and the two things you might
 *    want to do. Everything a header shows competes for attention with
 *    everything else in the interface.
 *
 *  THE DEV-MODE TOGGLE IS NO LONGER A HIDDEN CLICK ON THE LOGO
 *    Clicking the brand mark to reveal a developer panel is a party trick.
 *    It also meant a keyboard user could not reach it at all, since a bare
 *    icon with an onClick is not focusable and announces nothing.
 *
 *  EDIT THIS FILE WHEN
 *    - a control genuinely belongs at the top level of the app
 */
import { History, LogOut, Terminal, UserRound } from "lucide-react";
import { KanaimaLockup } from "../09-brand/KanaimaMark";

interface Props {
  isDevMode: boolean;
  onToggleDevMode: () => void;
  isDemoVisitor: boolean;
  userEmail?: string;
  /** Navigate to the privacy page without a full page load. */
  onPrivacy: () => void;
  historyCount: number;
  rightView: "report" | "history";
  onToggleHistory: () => void;
  onSignIn: () => void;
  onLogout: () => void;
}

/**
 * 32px tall, which is the smallest a control should be on a pointer device -
 * and every one of these has a visible label or an aria-label, so a screen
 * reader is not left reading "button".
 */
const CONTROL =
  "flex items-center gap-1.5 px-2.5 h-8 border font-mono text-[10.5px] " +
  "uppercase tracking-[0.12em] transition-colors";

export default function AppHeader({
  isDevMode,
  onToggleDevMode,
  isDemoVisitor,
  userEmail,
  onPrivacy,
  historyCount,
  rightView,
  onToggleHistory,
  onSignIn,
  onLogout,
}: Props) {
  return (
    <header className="sticky top-0 z-10 shrink-0 border-b border-line bg-surface">
      <div className="mx-auto flex h-[58px] max-w-7xl items-center gap-5 px-4">
        <KanaimaLockup />

        <div className="ml-auto flex items-center gap-2">
          <span className="hidden font-mono text-[10.5px] text-muted sm:inline">
            {isDemoVisitor ? "public demo" : userEmail}
          </span>

          <button
            onClick={onToggleHistory}
            aria-pressed={rightView === "history"}
            className={`${CONTROL} ${
              rightView === "history"
                ? "border-eyeshine-dim bg-raised text-eyeshine"
                : "border-line bg-transparent text-muted hover:text-ash"
            }`}
          >
            <History className="h-3.5 w-3.5" aria-hidden />
            <span className="hidden sm:inline">History</span>
            {historyCount > 0 && (
              <span className="ml-0.5 text-eyeshine-dim">{historyCount}</span>
            )}
          </button>

          {/* Was a hidden click on the logo. A real button, so it is
              reachable by keyboard and announces what it does. */}
          {!isDemoVisitor && (
            <button
              onClick={onToggleDevMode}
              aria-pressed={isDevMode}
              aria-label="Developer tools"
              className={`${CONTROL} ${
                isDevMode
                  ? "border-eyeshine-dim bg-raised text-eyeshine"
                  : "border-line bg-transparent text-muted hover:text-ash"
              }`}
            >
              <Terminal className="h-3.5 w-3.5" aria-hidden />
            </button>
          )}

          {/* A privacy policy reachable only by typing the URL is not a
              disclosure. An anchor rather than a button so it can be opened
              in a new tab and copied like any other link; the click handler
              keeps it a same-page navigation for everyone else. */}
          <a
            href="/privacy"
            onClick={(e) => {
              e.preventDefault();
              onPrivacy();
            }}
            className={`${CONTROL} border-line text-muted hover:border-eyeshine-dim hover:text-eyeshine no-underline`}
          >
            <span className="hidden sm:inline">Privacy</span>
            <span className="sm:hidden">?</span>
          </a>

          {isDemoVisitor ? (
            <button
              onClick={onSignIn}
              className={`${CONTROL} border-line text-muted hover:border-eyeshine-dim hover:text-eyeshine`}
            >
              <UserRound className="h-3.5 w-3.5" aria-hidden />
              <span className="hidden sm:inline">Sign in</span>
            </button>
          ) : (
            <button
              onClick={onLogout}
              className={`${CONTROL} border-line text-muted hover:border-[var(--color-gravity-0)] hover:text-[var(--color-gravity-0)]`}
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
