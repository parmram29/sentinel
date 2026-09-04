/**
 * ===========================================================================
 *  C8.5  CLI PANEL - presets, a command box, and a terminal
 * ===========================================================================
 *
 *  THIS PANEL IS HIDDEN FROM VISITORS, NOT DISABLED
 *    It renders only when the server says CLI execution is enabled AND the
 *    user is signed in. Showing a disabled button would advertise a capability
 *    and invite people to probe it; showing nothing is both cleaner and
 *    quieter.
 *
 *    The hiding is cosmetic either way. /api/execute requires an allowlisted
 *    operator in every mode (server 5.2), so a visitor calling it directly
 *    gets a 401 regardless of what the UI drew.
 *
 *  "Send to Payload" IS THE USEFUL BIT
 *    Scanner output is exactly the kind of text worth auditing - a dependency
 *    report full of CVEs is a good payload. This wires one tool's output into
 *    the other's input in a single click.
 */
import { ChevronRight, Loader2, Play } from "lucide-react";
import type { CliExecutionResult } from "../../types";
import { PRESET_COMMANDS } from "../06-tools/useCliRunner";

interface Props {
  cliCommand: string;
  setCliCommand: (v: string) => void;
  isExecutingCli: boolean;
  cliOutput: CliExecutionResult | null;
  onRun: () => void;
  onSendToPayload: (stdout: string) => void;
}

export default function CliPanel(p: Props) {
  return (
    <div className="flex-1 flex flex-col gap-3">
      {/* ---- presets: convenience only, never enforcement ---- */}
      <div className="flex flex-wrap gap-1.5">
        {PRESET_COMMANDS.map(({ label, cmd }) => (
          <button
            key={cmd}
            onClick={() => p.setCliCommand(cmd)}
            className="px-2.5 py-1 text-[10px] font-mono uppercase tracking-wider bg-raised hover:bg-raised text-ash hover:text-bone border border-line rounded transition-colors"
          >
            {label}
          </button>
        ))}
      </div>

      <div className="flex items-center gap-2">
        <div className="flex-1 relative rounded-lg border border-line bg-surface overflow-hidden focus-within:border-eyeshine-dim transition-colors flex items-center px-3">
          <ChevronRight className="w-4 h-4 text-eyeshine shrink-0" />
          <input
            type="text"
            value={p.cliCommand}
            onChange={(e) => p.setCliCommand(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && p.onRun()}
            placeholder="Select a preset or type an allowed command..."
            className="w-full py-3 px-2 bg-transparent text-ash font-mono text-sm focus:outline-none"
            spellCheck={false}
          />
        </div>
        <button
          onClick={p.onRun}
          disabled={p.isExecutingCli || !p.cliCommand.trim()}
          className="flex items-center gap-2 px-4 py-3 bg-eyeshine hover:bg-eyeshine-dim disabled:bg-raised disabled:text-muted text-ground font-mono text-xs uppercase tracking-wider font-semibold rounded transition-colors shrink-0"
        >
          {p.isExecutingCli ? (
            <Loader2 className="w-4 h-4 animate-spin" />
          ) : (
            <Play className="w-4 h-4" />
          )}
          Execute
        </button>
      </div>

      {/* ---- terminal ---- */}
      <div className="flex-1 rounded-lg border border-line bg-black overflow-hidden flex flex-col">
        <div className="px-4 py-2 border-b border-line bg-surface flex items-center justify-between">
          <span className="text-[10px] font-mono uppercase tracking-widest text-muted">
            Terminal Output
          </span>
          {p.cliOutput && (
            <button
              onClick={() => p.onSendToPayload(p.cliOutput!.stdout)}
              className="text-[10px] font-mono uppercase tracking-widest text-eyeshine hover:text-eyeshine transition-colors"
            >
              Send to Payload
            </button>
          )}
        </div>

        <div className="flex-1 p-4 overflow-y-auto font-mono text-xs whitespace-pre-wrap">
          {!p.cliOutput && !p.isExecutingCli && (
            <span className="text-muted">Ready for command execution...</span>
          )}
          {p.isExecutingCli && (
            <span className="text-eyeshine animate-pulse">Executing command...</span>
          )}
          {p.cliOutput && (
            <div className="flex flex-col gap-4">
              {p.cliOutput.stdout && (
                <Stream label="stdout" tone="text-muted" body="text-ash">
                  {p.cliOutput.stdout}
                </Stream>
              )}
              {p.cliOutput.stderr && (
                <Stream label="stderr" tone="text-[var(--color-gravity-2)]/70" body="text-[var(--color-gravity-2)]">
                  {p.cliOutput.stderr}
                </Stream>
              )}
              {p.cliOutput.error && (
                <Stream label="error" tone="text-[var(--color-gravity-0)]/70" body="text-[var(--color-gravity-0)]">
                  {p.cliOutput.error}
                </Stream>
              )}
              {!p.cliOutput.stdout && !p.cliOutput.stderr && !p.cliOutput.error && (
                <span className="text-muted italic">
                  Command executed with no output.
                </span>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function Stream({
  label,
  tone,
  body,
  children,
}: {
  label: string;
  tone: string;
  body: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <span className={`${tone} select-none`}>{label} &gt;</span>
      <div className={`${body} mt-1`}>{children}</div>
    </div>
  );
}
