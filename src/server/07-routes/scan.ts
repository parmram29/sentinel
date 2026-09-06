/**
 * ===========================================================================
 *  7.9  POST /api/scan - run a scanner against a host on your own network
 * ===========================================================================
 *
 *  THIS IS THE MOST DANGEROUS ROUTE IN THE APPLICATION, AND IT REPLACES THE
 *  PREVIOUS HOLDER OF THAT TITLE
 *    7.3 takes a command STRING from the caller. This takes a tool id, a
 *    profile id and a target, and builds the command itself. The caller
 *    cannot express a flag, so there is no flag to smuggle.
 *
 *    That distinction is the whole design. 7.3 survived because its
 *    allowlist happened to contain programs with dull arguments, and it was
 *    still exploitable through them - `cat package.json ../../.env` passed
 *    the check until this phase (see 3.6). nmap would not have survived a
 *    week: its own flags write files and execute Lua.
 *
 *  SIX LOCKS, and none of them is trusted alone
 *    1. requireOperator      a signed-in account on the allowlist (5.2),
 *                            never widened by public demo mode, and never
 *                            reachable by an MCP token (M.0).
 *    2. SCANNING_ENABLED     off by default, like every dangerous feature.
 *    3. findProfile          the tool and profile must both exist. An
 *                            unknown one is not a 404, it is a refusal.
 *    4. checkTarget (3.13)   one host, resolved, on your own network or
 *                            explicitly permitted. A legal boundary as much
 *                            as a technical one.
 *    5. argvFor (3.14)       the argument vector comes from a fixed
 *                            template. The target is one array element.
 *    6. execFile, no shell   no string is ever handed to a shell.
 *
 *  EVERY SCAN IS LOGGED BEFORE IT RUNS
 *    Not after. A scan that hangs, times out or crashes the process must
 *    still leave a record that it was attempted, by whom, and against what.
 *    "Which of these did I actually run" is the first question anybody asks
 *    when a scan reaches somewhere it should not have.
 *
 *  EDIT THIS FILE WHEN
 *    - a scanner is added (that is 3.14, not here)
 */
import type { Request, Response } from "express";
import { execFile } from "node:child_process";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid, getUser } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { checkTarget } from "../03-security/targets.js";
import { argvFor, findProfile, SCANNERS } from "../03-security/scanners.js";
import {
  findingsFromNikto,
  findingsFromPorts,
  hostIsUp,
  parseNmapXml,
} from "../03-detect/scan-parse.js";
import { SCANNING_ENABLED } from "../01-config/env.js";
import { byRisk } from "../../lib/risk.js";

/** Enough for a full-port scan's XML; far short of anything that could exhaust memory. */
const MAX_OUTPUT_BYTES = 1024 * 1024 * 8;

interface RunResult {
  stdout: string;
  stderr: string;
  code: number | null;
  timedOut: boolean;
}

/**
 * Run the tool.
 *
 * execFile with an argument ARRAY and no shell, which is the same rule 3.6
 * states: exec builds a string for a shell to reinterpret, execFile hands a
 * program a list. The parallel with parameterised SQL is exact.
 */
function run(binary: string, args: string[], timeoutSeconds: number): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      binary,
      args,
      {
        timeout: timeoutSeconds * 1000,
        maxBuffer: MAX_OUTPUT_BYTES,
        shell: false,
        // No inherited environment beyond PATH. A scanner has no business
        // reading QWEN_API_KEY or DATABASE_URL, and a tool that logs its own
        // environment on a crash should find nothing worth having.
        env: { PATH: process.env.PATH ?? "" },
      },
      (err: any, stdout, stderr) => {
        // ENOENT means the binary is not installed, which is a configuration
        // answer rather than a scan result and deserves its own message.
        if (err && err.code === "ENOENT") return reject(err);

        resolve({
          stdout: stdout ?? "",
          stderr: stderr ?? "",
          code: typeof err?.code === "number" ? err.code : err ? 1 : 0,
          timedOut: err?.killed === true || err?.signal === "SIGTERM",
        });
      },
    );

    child.on("error", reject);
  });
}

export async function scanRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);
  const user = getUser(req)?.email;

  // --- Lock 2: the feature switch ----------------------------------------
  if (!SCANNING_ENABLED)
    return res.status(403).json({
      error:
        "Network scanning is disabled on this instance. Set SCANNING_ENABLED=true " +
        "in .env, and only on a machine where you are entitled to scan the network " +
        "it can reach.",
    });

  const { tool, profile, target } = req.body ?? {};

  if (typeof tool !== "string" || typeof profile !== "string" || typeof target !== "string")
    return res.status(400).json({
      error: "Send tool, profile and target as strings.",
      available: SCANNERS.map((t) => ({
        tool: t.id,
        summary: t.summary,
        profiles: t.profiles.map((p) => ({ id: p.id, summary: p.summary })),
      })),
    });

  // --- Lock 3: the tool and profile must exist ---------------------------
  const found = findProfile(tool, profile);
  if (!found) {
    // A strike, not a 404. Somebody asking for a tool that does not exist is
    // either confused or probing, and the response is the same either way.
    strike(ip, `Unknown scan profile: ${tool}/${profile}`.slice(0, 80), rid);
    siem("HIGH", "SCAN_BLOCKED", ip, rid, { reason: "unknown profile", tool, profile, user });
    return res.status(403).json({ error: `No such tool or profile: ${tool}/${profile}` });
  }

  // --- Lock 4: the target -------------------------------------------------
  const decision = await checkTarget(target);
  if (!decision.allowed) {
    strike(ip, `Refused scan target: ${target}`.slice(0, 80), rid);
    siem("HIGH", "SCAN_BLOCKED", ip, rid, {
      reason: decision.reason,
      target: String(target).slice(0, 120),
      user,
    });
    return res.status(403).json({ error: decision.reason });
  }

  // --- Lock 5: the argument vector ---------------------------------------
  const argv = argvFor(found.profile, target);

  // BEFORE, NOT AFTER. A scan that hangs or kills the process must still
  // leave a record of having been attempted.
  siem("HIGH", "SCAN_STARTED", ip, rid, {
    user,
    tool: found.tool.id,
    profile: found.profile.id,
    target,
    resolved: decision.addresses,
    // The exact command, so the log answers "what did it actually run"
    // without anybody reconstructing it from a template.
    command: `${found.tool.binary} ${argv.join(" ")}`,
  });

  const startedAt = Date.now();

  let result: RunResult;
  try {
    result = await run(found.tool.binary, argv, found.profile.timeoutSeconds);
  } catch (err: any) {
    if (err?.code === "ENOENT")
      return res.status(503).json({
        error:
          `${found.tool.binary} is not installed on this machine. ` +
          `On Kali: sudo apt install ${found.tool.binary}`,
      });
    siem("HIGH", "SCAN_FAILED", ip, rid, { user, tool, profile, error: err?.message });
    return res.status(500).json({ error: `Scan failed: ${err?.message ?? err}` });
  }

  const seconds = Math.round((Date.now() - startedAt) / 1000);

  let findings;
  let summary: Record<string, unknown>;

  if (found.tool.id === "nmap") {
    const ports = parseNmapXml(result.stdout);
    findings = findingsFromPorts(target, ports);
    summary = {
      hostUp: hostIsUp(result.stdout),
      openPorts: ports.length,
      // Reported so that "parsed nothing" is visible rather than silent. A
      // hand-rolled parser that stops matching after an upstream change looks
      // exactly like a clean host, which is the worst failure a security tool
      // has.
      parsed: ports.length,
    };
  } else {
    findings = findingsFromNikto(target, result.stdout);
    summary = { itemsReported: findings.length };
  }

  siem("INFO", "SCAN_COMPLETE", ip, rid, {
    user,
    tool: found.tool.id,
    profile: found.profile.id,
    target,
    seconds,
    findings: findings.length,
    timedOut: result.timedOut,
  });

  res.json({
    tool: found.tool.id,
    profile: found.profile.id,
    target,
    resolved: decision.addresses,
    seconds,
    timedOut: result.timedOut,
    // Ranked by expected loss, exactly like every other finding in the
    // product. A scan result that bypassed the ranking would be a second,
    // unmeasured product wearing the same interface.
    findings: byRisk(findings),
    summary,
    // The tool's own words, so an operator can check the parsing rather than
    // trusting it. Truncated, because a full-port XML document is large and
    // this is a diagnostic rather than the result.
    raw: result.stdout.slice(0, 20_000),
    stderr: result.stderr.slice(0, 4_000),
  });
}
