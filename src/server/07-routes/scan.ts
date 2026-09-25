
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


const MAX_OUTPUT_BYTES = 1024 * 1024 * 8;

interface RunResult {
  stdout: string;
  stderr: string;
  code: number | null;
  timedOut: boolean;
}


function run(binary: string, args: string[], timeoutSeconds: number): Promise<RunResult> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      binary,
      args,
      {
        timeout: timeoutSeconds * 1000,
        maxBuffer: MAX_OUTPUT_BYTES,
        shell: false,
        
        
        
        env: { PATH: process.env.PATH ?? "" },
      },
      (err: any, stdout, stderr) => {
        
        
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

  
  const found = findProfile(tool, profile);
  if (!found) {
    
    
    strike(ip, `Unknown scan profile: ${tool}/${profile}`.slice(0, 80), rid);
    siem("HIGH", "SCAN_BLOCKED", ip, rid, { reason: "unknown profile", tool, profile, user });
    return res.status(403).json({ error: `No such tool or profile: ${tool}/${profile}` });
  }

  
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

  
  const argv = argvFor(found.profile, target);

  
  
  siem("HIGH", "SCAN_STARTED", ip, rid, {
    user,
    tool: found.tool.id,
    profile: found.profile.id,
    target,
    resolved: decision.addresses,
    
    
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
    
    
    
    findings: byRisk(findings),
    summary,
    
    
    
    raw: result.stdout.slice(0, 20_000),
    stderr: result.stderr.slice(0, 4_000),
  });
}
