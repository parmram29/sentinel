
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
