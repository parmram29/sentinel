
import { useEffect, useState } from "react";
import { LockKeyhole, ShieldCheck, TerminalSquare, X } from "lucide-react";
import CliPanel from "./CliPanel";
import OperatorTerminal from "./OperatorTerminal";
import type { CliExecutionResult } from "../../types";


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
  
  available: boolean;
  
  passphrase?: string;
  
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
      {}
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

      {}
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
