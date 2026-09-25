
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
    
    if (!CLI_EXECUTION_ENABLED)
      return res
        .status(403)
        .json({ error: "Command execution is disabled on this instance." });

    const { command } = req.body;
    if (!command || typeof command !== "string")
      return res.status(400).json({ error: "No command provided." });

    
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

    
    const [program, ...args] = command.trim().split(/\s+/);
    const { stdout, stderr } = await execFileAsync(program, args, {
      timeout: EXEC_TIMEOUT_MS,
      maxBuffer: EXEC_MAX_BUFFER,
      shell: false,
    });
    res.json({ stdout, stderr, error: null });
  } catch (error: any) {
    
    res.json({
      stdout: error.stdout ?? "",
      stderr: error.stderr ?? "",
      error: error.message ?? "Command execution failed.",
    });
  }
}
