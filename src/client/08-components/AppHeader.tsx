/**
 * ===========================================================================
 *  C8.1  APP HEADER - identity, the shield, and everything else in a menu
 * ===========================================================================
 *
 *  WHAT WAS REMOVED, AND WHY
 *    The old header carried a dolphin emoji, "DSC-7", "BUILD-447" and
 *    "Anomaly Detection Active". None of them meant anything - they were
 *    decoration dressed as telemetry, which is worse than no telemetry
 *    because a reader has to work out that they are noise before ignoring
 *    them.
 *
 *  ONE PROMINENT CONTROL, THE REST IN A MENU
 *    The top bar used to be a row of five equal buttons (history, dev,
 *    privacy, sign-out...). Five equal controls means none of them reads as
 *    primary, and the row wraps on a phone. So the SHIELD - the operator
 *    terminal - is the one button that stays out front, because it is the
 *    thing an operator reaches for. History, Privacy and Sign-out fold into
 *    a single overflow menu; they are navigation, not the work.
 *
 *  THE SHIELD, NOT A "DEV MODE" TOGGLE
 *    The terminal sits behind a passphrase (C8.11). The header just opens the
 *    overlay; the lock lives there. A shoulder-surfer sees a shield, not a
 *    labelled "developer tools" hint at what is behind it.
 *
 *  EDIT THIS FILE WHEN
 *    - a control genuinely belongs at the top level of the app (in front of
 *      the menu), or the menu's contents change.
 */
import { useEffect, useRef, useState } from "react";
import { History, LogOut, Menu, ShieldHalf, UserRound } from "lucide-react";
import { KanaimaLockup } from "../09-brand/KanaimaMark";

interface Props {
  /** True while the operator terminal overlay is open. */
  terminalOpen: boolean;
  onToggleTerminal: () => void;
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

/** A row inside the overflow menu. Full width, left aligned, hover-lit. */
const MENU_ITEM =
  "flex w-full items-center gap-2.5 px-3 h-9 font-mono text-[11px] " +
  "uppercase tracking-[0.1em] text-ash hover:bg-raised hover:text-bone " +
  "transition-colors text-left";

export default function AppHeader({
  terminalOpen,
  onToggleTerminal,
  isDemoVisitor,
  userEmail,
  onPrivacy,
  historyCount,
  rightView,
  onToggleHistory,
  onSignIn,
  onLogout,
}: Props) {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  // Close the overflow menu on an outside click or Escape. A menu that only
  // closes by re-clicking the trigger feels broken the first time you miss it.
  useEffect(() => {
    if (!menuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [menuOpen]);

  return (
    <header className="sticky top-0 z-10 shrink-0 border-b border-line bg-surface">
      <div className="flex h-[58px] w-full items-center gap-5 px-4">
        <KanaimaLockup />

        <div className="ml-auto flex items-center gap-2">
          <span className="hidden font-mono text-[10.5px] text-muted sm:inline">
            {isDemoVisitor ? "public demo" : userEmail}
          </span>

          {/* The shield: the one control kept out front. Opens the operator
              terminal overlay, which then asks for the passphrase (C8.11).
              Hidden from public visitors - they have nothing behind it. */}
          {!isDemoVisitor && (
            <button
              onClick={onToggleTerminal}
              aria-pressed={terminalOpen}
              aria-label="Operator terminal"
              title="Operator terminal"
              className={`${CONTROL} ${
                terminalOpen
                  ? "border-eyeshine-dim bg-raised text-eyeshine"
                  : "border-line bg-transparent text-muted hover:border-eyeshine-dim hover:text-eyeshine"
              }`}
            >
              <ShieldHalf className="h-3.5 w-3.5" aria-hidden />
              <span className="hidden sm:inline">Terminal</span>
            </button>
          )}

          {/* Everything else - navigation, not the work - folds into one
              overflow menu so the bar stays a shield and a menu, not a row
              of five. */}
          <div className="relative" ref={menuRef}>
            <button
              onClick={() => setMenuOpen((o) => !o)}
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              aria-label="Menu"
              className={`${CONTROL} ${
                menuOpen
                  ? "border-eyeshine-dim bg-raised text-eyeshine"
                  : "border-line bg-transparent text-muted hover:text-ash"
              }`}
            >
              <Menu className="h-3.5 w-3.5" aria-hidden />
            </button>

            {menuOpen && (
              <div
                role="menu"
                className="absolute right-0 top-[calc(100%+6px)] z-20 w-44 border border-line bg-surface py-1 shadow-lg shadow-black/40"
              >
                <button
                  role="menuitem"
                  onClick={() => {
                    onToggleHistory();
                    setMenuOpen(false);
                  }}
                  className={`${MENU_ITEM} ${
                    rightView === "history" ? "text-eyeshine" : ""
                  }`}
                >
                  <History className="h-3.5 w-3.5" aria-hidden />
                  <span className="flex-1">History</span>
                  {historyCount > 0 && (
                    <span className="text-eyeshine-dim">{historyCount}</span>
                  )}
                </button>

                <a
                  role="menuitem"
                  href="/privacy"
                  onClick={(e) => {
                    e.preventDefault();
                    onPrivacy();
                    setMenuOpen(false);
                  }}
                  className={`${MENU_ITEM} no-underline`}
                >
                  <span className="flex h-3.5 w-3.5 items-center justify-center text-[12px]">
                    ?
                  </span>
                  <span className="flex-1">Privacy</span>
                </a>

                <div className="my-1 border-t border-line" />

                {isDemoVisitor ? (
                  <button
                    role="menuitem"
                    onClick={() => {
                      onSignIn();
                      setMenuOpen(false);
                    }}
                    className={MENU_ITEM}
                  >
                    <UserRound className="h-3.5 w-3.5" aria-hidden />
                    <span className="flex-1">Sign in</span>
                  </button>
                ) : (
                  <button
                    role="menuitem"
                    onClick={() => {
                      onLogout();
                      setMenuOpen(false);
                    }}
                    className={`${MENU_ITEM} hover:text-[var(--color-gravity-0)]`}
                  >
                    <LogOut className="h-3.5 w-3.5" aria-hidden />
                    <span className="flex-1">Sign out</span>
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
