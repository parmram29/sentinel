/**
 * ===========================================================================
 *  4.2  GUARDS - the two cheapest refusals, run before anything else
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    ipGuard  - is this address already blocked, locally or by CrowdSec?
 *    uaGuard  - does the caller announce itself as a vulnerability scanner?
 *
 *  WHY THESE RUN FIRST
 *    A Map lookup costs microseconds. An AI call costs five seconds and real
 *    money. Order your middleware cheapest-refusal-first and the expensive
 *    work only ever runs for requests that deserve it.
 *
 *  HONEST LIMITS OF uaGuard
 *    A User-Agent is chosen by the client, so anyone can simply not say
 *    "sqlmap". This stops unsophisticated automated scanning and nothing more.
 *    It is worth having because it is nearly free, not because it is strong.
 */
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
