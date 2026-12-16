
import { useEffect, useRef, useState } from "react";
import { Gauge, Github, History, LogOut, Menu, ShieldHalf, UserRound } from "lucide-react";
import { KanaimaLockup } from "../09-brand/KanaimaMark";

interface Props {

  terminalOpen: boolean;
  onToggleTerminal: () => void;
  isDemoVisitor: boolean;
  userEmail?: string;

  onPrivacy: () => void;
  isOperator: boolean;
  onAdmin: () => void;
  historyCount: number;
  rightView: "report" | "history";
  onToggleHistory: () => void;
  onSignIn: () => void;
  onLogout: () => void;

  // Independent of isOperator/userEmail above - a tenant and an operator
  // are two separate sessions that can coexist in one browser (see
  // tenant-session.ts). tenantGithubLogin is null both when nobody is
  // signed in as a tenant and while that check is still loading.
  tenantGithubLogin: string | null;
  showAccountEntry: boolean;
  onAccount: () => void;
}


const CONTROL =
  "flex items-center gap-1.5 px-2.5 h-8 border font-mono text-[10.5px] " +
  "uppercase tracking-[0.12em] transition-colors";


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
  isOperator,
  onAdmin,
  historyCount,
  rightView,
  onToggleHistory,
  onSignIn,
  onLogout,
  tenantGithubLogin,
  showAccountEntry,
  onAccount,
}: Props) {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  
  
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

          {tenantGithubLogin && (
            <span className="hidden items-center gap-1 font-mono text-[10.5px] text-eyeshine-dim sm:flex">
              <Github className="h-3 w-3" aria-hidden />
              {tenantGithubLogin}
            </span>
          )}

          {}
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

          {}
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

                {isOperator && (
                  <button
                    role="menuitem"
                    onClick={() => {
                      onAdmin();
                      setMenuOpen(false);
                    }}
                    className={MENU_ITEM}
                  >
                    <Gauge className="h-3.5 w-3.5" aria-hidden />
                    <span className="flex-1">Admin</span>
                  </button>
                )}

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

                {showAccountEntry && (
                  <button
                    role="menuitem"
                    onClick={() => {
                      onAccount();
                      setMenuOpen(false);
                    }}
                    className={MENU_ITEM}
                  >
                    <Github className="h-3.5 w-3.5" aria-hidden />
                    <span className="flex-1">Account</span>
                  </button>
                )}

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
