
import type { Request, Response, NextFunction } from "express";
import { siem } from "../02-observability/siem.js";
import { blockIP, isBlocked } from "../03-security/reputation.js";
import { crowdSecCheck } from "../03-security/crowdsec.js";
import { getIP, getRid } from "./request.js";

export async function ipGuard(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const ip = getIP(req);
  const rid = getRid(req);

  if (await isBlocked(ip)) {
    siem("WARN", "BLOCKED_IP_HIT", ip, rid, {
      path: req.path,
      method: req.method,
    });
    return res.status(403).json({ error: "Access denied." });
  }

  if (await crowdSecCheck(ip, rid)) {
    blockIP(ip, "CrowdSec: malicious/suspicious reputation", rid);
    return res.status(403).json({ error: "Access denied." });
  }

  next();
}

const SCANNER_UA =
  /sqlmap|nikto|nmap|masscan|dirsearch|gobuster|wfuzz|burpsuite|zgrab|nuclei|python-requests\/2\.[01]/i;

export function uaGuard(req: Request, res: Response, next: NextFunction) {
  const ua = req.headers["user-agent"] ?? "";
  if (SCANNER_UA.test(ua)) {
    blockIP(getIP(req), `Scanner UA: ${ua.slice(0, 80)}`, getRid(req));
    return res.status(403).json({ error: "Access denied." });
  }
  next();
}
