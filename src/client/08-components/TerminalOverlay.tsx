/**
 * ===========================================================================
 *  C8.11  TERMINAL - the operator console, behind a passphrase
 * ===========================================================================
 *
 *  WHAT IT IS
 *    A full-screen overlay that holds the CLI panel (C8.5): scanner presets, a
 *    command box, and the output. Opened from the shield in the top bar, and
 *    locked behind a passphrase the operator sets - the "second password" that
 *    sits under the shield.
 *
 *  THE LOCK IS UX, NOT THE SECURITY BOUNDARY - AND THIS FILE SAYS SO
 *    /api/execute enforces an allowlisted operator SESSION on the server in
 *    every mode (server 5.2). A visitor who calls it directly gets a 401 no
 *    matter what this overlay drew. So this passphrase is friction and intent -
 *    it stops a shoulder-surfer or an unattended laptop from firing commands -
 *    not a secret that guards execution. It is checked client-side on purpose;
 *    treating it as real security would be the mistake the whole project
 *    refuses to make.
 *
 *    Because it is not a secret, the expected value is set in plain .env
 *    (TERMINAL_PASSPHRASE) and served to operators via /api/runtime (7.5) - not
 *    read from a VITE_ env, which would inline it into the public bundle AND
 *    pretend it was a server secret, wrong twice. The constant below is only the
 *    fallback for an install that sets nothing.
 *
 *  ARMED FOR THE SESSION
 *    Once the passphrase is accepted it stays armed until the tab closes
 *    (sessionStorage), so an operator is not re-prompted every time they open
 *    the console during one sitting. Closing the tab drops it.
 *
 *  EDIT THIS FILE WHEN
 *    - the operator changes the passphrase, or the lock graduates to a real
 *      server-checked challenge.
 */
import { useEffect, useState } from "react";
import { LockKeyhole, ShieldCheck, TerminalSquare, X } from "lucide-react";
import CliPanel from "./CliPanel";
import OperatorTerminal from "./OperatorTerminal";
import type { CliExecutionResult } from "../../types";

/** Fallback when the server sends no TERMINAL_PASSPHRASE. See the header. */
const DEFAULT_PASSPHRASE = "hunt-the-weakness";
const ARMED_KEY = "kanaima.terminal.armed";

function readArmed(): boolean {
  try {
    return sessionStorage.getItem(ARMED_KEY) === "1";
  } catch {
    return false;
  }
}

interface Props {
  open: boolean;
  onClose: () => void;
  /** False when the server has CLI disabled or nobody is signed in. */
  available: boolean;
  /** From /api/runtime (operator-only); falls back to the default constant. */
  passphrase?: string;
  /**
   * The server has the interactive shell (8.5) on: once unlocked, show a real
   * PTY terminal instead of the allowlisted scanner runner.
   */
  operatorShell?: boolean;
  cliCommand: string;
  setCliCommand: (v: string) => void;
  isExecutingCli: boolean;
  cliOutput: CliExecutionResult | null;
  onRun: () => void;
  onSendToPayload: (stdout: string) => void;
}

export default function TerminalOverlay(p: Props) {
  const [armed, setArmed] = useState(readArmed);
  const [entry, setEntry] = useState("");
  const [wrong, setWrong] = useState(false);

  // Escape closes the overlay. Registered unconditionally (hooks rules); the
  // listener no-ops while closed.
  useEffect(() => {
    if (!p.open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") p.onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [p.open, p.onClose]);

  if (!p.open) return null;

  function submit(e: React.FormEvent) {
    e.preventDefault();
    if (entry === (p.passphrase || DEFAULT_PASSPHRASE)) {
      try {
        sessionStorage.setItem(ARMED_KEY, "1");
      } catch {
        // sessionStorage can throw in private mode; arm for this render anyway.
      }
      setArmed(true);
      setWrong(false);
      setEntry("");
    } else {
      setWrong(true);
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex flex-col bg-ground/95 backdrop-blur-[1px]">
      {/* title bar */}
      <div className="flex h-11 shrink-0 items-center justify-between border-b border-line bg-surface px-4">
        <span className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.18em] text-ash">
          <TerminalSquare className="h-4 w-4 text-eyeshine" />
          Operator Terminal
        </span>
        <button
          onClick={p.onClose}
          aria-label="Close terminal"
          className="flex items-center gap-1.5 border border-line px-2.5 h-8 font-mono text-[10.5px] uppercase tracking-[0.12em] text-muted hover:text-bone hover:border-line-soft transition-colors"
        >
          <X className="h-3.5 w-3.5" />
          Esc
        </button>
      </div>

      {/* body */}
      <div className="flex-1 min-h-0 overflow-auto p-4">
        {!p.available ? (
          <div className="mx-auto mt-16 max-w-md text-center font-mono text-[12px] text-muted">
            <ShieldCheck className="mx-auto mb-3 h-8 w-8 text-eyeshine-dim" />
            <p className="text-ash">Terminal execution is not enabled for this session.</p>
            <p className="mt-2">
              Sign in as an operator and set CLI_ENABLED on the server. Execution is
              allowlisted server-side (5.2); this console will not run commands until then.
            </p>
          </div>
        ) : !armed ? (
          <form onSubmit={submit} className="mx-auto mt-16 flex max-w-xs flex-col items-center gap-3">
            <LockKeyhole className="h-8 w-8 text-eyeshine" />
            <p className="text-center font-mono text-[11px] uppercase tracking-[0.16em] text-ash">
              Passphrase required
            </p>
            <input
              type="password"
              autoFocus
              value={entry}
              onChange={(e) => {
                setEntry(e.target.value);
                setWrong(false);
              }}
              placeholder="second password"
              className={`w-full h-9 bg-surface border px-3 font-mono text-[12px] text-bone outline-none transition-colors ${
                wrong ? "border-gravity-0" : "border-line focus:border-eyeshine-dim"
              }`}
            />
            {wrong && (
              <span className="font-mono text-[10.5px] text-gravity-0">
                wrong passphrase
              </span>
            )}
            <button
              type="submit"
              className="h-9 w-full bg-eyeshine px-3 font-mono text-[11px] font-bold uppercase tracking-[0.12em] text-ground hover:bg-eyeshine-dim transition-colors"
            >
              Unlock
            </button>
          </form>
        ) : p.operatorShell ? (
          // A real PTY (8.5). The container needs a definite height for xterm
          // to measure rows against, hence the explicit calc.
          <div className="h-[calc(100vh-7rem)] border border-line bg-[#121316] p-2">
            <OperatorTerminal />
          </div>
        ) : (
          <CliPanel
            cliCommand={p.cliCommand}
            setCliCommand={p.setCliCommand}
            isExecutingCli={p.isExecutingCli}
            cliOutput={p.cliOutput}
            onRun={p.onRun}
            onSendToPayload={p.onSendToPayload}
          />
        )}
      </div>
    </div>
  );
}
