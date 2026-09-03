/**
 * ===========================================================================
 *  C6.2  CLI RUNNER - run an allowlisted scanner on the host
 * ===========================================================================
 *
 *  THE PRESETS ARE A UI CONVENIENCE, NOT A SECURITY CONTROL
 *    They exist so the common commands are one click away. They are NOT what
 *    keeps this safe - a user can type anything into the box, and the browser
 *    is not where that gets decided.
 *
 *    The real controls are all server-side (server sections 3.6 and 7.3): an
 *    operator-only gate, a feature switch that is off by default, shell
 *    metacharacter rejection, an exact allowlist, and execFile with no shell.
 *
 *    Keep the presets in sync with the server's ALLOWED_COMMANDS, but never
 *    mistake them for enforcement.
 *
 *  WHY ERRORS BECOME OUTPUT RATHER THAN AN ERROR STATE
 *    A scanner exiting non-zero is a normal RESULT - `npm audit` exits 1 when
 *    it finds vulnerabilities, which is precisely what the user wants to read.
 *    So a failure is rendered in the terminal pane, not as an app error.
 */
import { useState } from "react";
import type { CliExecutionResult } from "../../types";
import { executeCliCommand } from "../../services/auditService";

export const PRESET_COMMANDS = [
  { label: "npm audit", cmd: "npm audit" },
  { label: "npm outdated", cmd: "npm outdated" },
  { label: "pip-audit", cmd: "pip-audit" },
  { label: "bandit", cmd: "bandit -r ." },
  { label: "semgrep", cmd: "semgrep --config auto ." },
  { label: "trivy fs", cmd: "trivy fs ." },
  { label: "git log", cmd: "git log --oneline -20" },
  { label: "package.json", cmd: "cat package.json" },
  { label: "requirements.txt", cmd: "cat requirements.txt" },
] as const;

export function useCliRunner() {
  const [cliCommand, setCliCommand] = useState("");
  const [isExecutingCli, setIsExecutingCli] = useState(false);
  const [cliOutput, setCliOutput] = useState<CliExecutionResult | null>(null);

  const runCliCommand = async () => {
    if (!cliCommand.trim()) return;

    setIsExecutingCli(true);
    setCliOutput(null);
    try {
      setCliOutput(await executeCliCommand(cliCommand));
    } catch (err: any) {
      // Rendered in the terminal pane - see the header.
      setCliOutput({
        stdout: "",
        stderr: "",
        error: err.message || "Execution failed.",
      });
    } finally {
      setIsExecutingCli(false);
    }
  };

  return {
    cliCommand,
    setCliCommand,
    isExecutingCli,
    cliOutput,
    runCliCommand,
  };
}
