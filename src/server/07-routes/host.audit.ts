
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid, getUser } from "../04-http/request.js";
import { HOST_AUDIT_ENABLED } from "../01-config/env.js";
import { auditHost, everyHostProbe } from "../03-detect/host/audit.js";

export async function hostAuditRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);
  const user = getUser(req)?.email;

  
  if (!HOST_AUDIT_ENABLED)
    return res.status(403).json({
      error:
        "The host self-audit is disabled on this instance. Set " +
        "HOST_AUDIT_ENABLED=true in .env, on the machine you want audited. It " +
        "runs fixed, read-only probes of this host and sends nothing to any " +
        "other machine.",
      
      
      probes: everyHostProbe(),
    });

  
  
  siem("HIGH", "HOST_AUDIT_STARTED", ip, rid, { user });

  const startedAt = Date.now();

  let result;
  try {
    result = await auditHost();
  } catch (err: any) {
    siem("HIGH", "HOST_AUDIT_FAILED", ip, rid, { user, error: err?.message ?? String(err) });
    return res.status(500).json({ error: `Host audit failed: ${err?.message ?? err}` });
  }

  const seconds = Math.round((Date.now() - startedAt) / 1000);

  siem("INFO", "HOST_AUDIT_COMPLETE", ip, rid, {
    user,
    seconds,
    findings: result.findings.length,
    gaps: result.gaps.length,
  });

  res.json({
    seconds,
    
    
    findings: result.findings,
    
    
    gaps: result.gaps,
    summary: result.summary,
    
    
    probes: everyHostProbe(),
  });
}
