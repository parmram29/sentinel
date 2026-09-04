/**
 * ===========================================================================
 *  7.3  POST /api/execute - run an allowlisted scanner on the host
 * ===========================================================================
 *
 *  THE MOST DANGEROUS ROUTE IN THE APPLICATION
 *    It runs programs on the machine this server is running on. Read 3.6
 *    before changing anything here.
 *
 *  FOUR INDEPENDENT LOCKS
 *    1. requireOperator      a signed-in account on the allowlist (5.2).
 *                            NEVER widened by public demo mode.
 *    2. ENABLE_CLI_EXECUTION off by default. Most deployments never need this.
 *    3. isCommandAllowed     metacharacter rejection, then an exact allowlist.
 *    4. execFile, no shell   the command is split into program + arguments, so
 *                            there is no shell to inject into even if the
 *                            allowlist is later extended carelessly.
 *
 *    Any one of these would stop the original RCE. All four are kept, because
 *    defence that relies on one check being perfect is not defence.
 *
 *  WHY THE CATCH RETURNS 200
 *    A scanner exiting non-zero is a normal RESULT, not a server error -
 *    `npm audit` exits 1 when it finds vulnerabilities, which is exactly the
 *    output the user wants to see.
 */
import type { Request, Response } from "express";
import { execFile } from "child_process";
import { promisify } from "util";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid, getUser } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { isCommandAllowed } from "../03-security/commands.js";
import { CLI_EXECUTION_ENABLED } from "../01-config/env.js";

const execFileAsync = promisify(execFile);

const EXEC_TIMEOUT_MS = 30_000;
const EXEC_MAX_BUFFER = 1024 * 1024 * 5;

export async function executeRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  try {
    // --- Lock 2: the feature switch --------------------------------------
    if (!CLI_EXECUTION_ENABLED)
      return res
        .status(403)
        .json({ error: "Command execution is disabled on this instance." });

    const { command } = req.body;
    if (!command || typeof command !== "string")
      return res.status(400).json({ error: "No command provided." });

    // --- Lock 3: the allowlist -------------------------------------------
    if (!isCommandAllowed(command)) {
      strike(ip, `Disallowed command: ${command.slice(0, 80)}`, rid);
      siem("HIGH", "COMMAND_BLOCKED", ip, rid, {
        command: command.slice(0, 200),
      });
      return res.status(403).json({
        error: "Command not permitted. Only security audit tools are allowed.",
      });
    }

    siem("INFO", "COMMAND_EXEC", ip, rid, {
      command,
      user: getUser(req)?.email,
    });

    // --- Lock 4: no shell ------------------------------------------------
    const [program, ...args] = command.trim().split(/\s+/);
    const { stdout, stderr } = await execFileAsync(program, args, {
      timeout: EXEC_TIMEOUT_MS,
      maxBuffer: EXEC_MAX_BUFFER,
      shell: false,
    });
    res.json({ stdout, stderr, error: null });
  } catch (error: any) {
    // A non-zero exit is a result, not a failure - return what it printed.
    res.json({
      stdout: error.stdout ?? "",
      stderr: error.stderr ?? "",
      error: error.message ?? "Command execution failed.",
    });
  }
}
