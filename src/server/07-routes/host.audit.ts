/**
 * ===========================================================================
 *  7.13  POST /api/host/audit - audit the machine Sentinel runs on
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Runs the host detector (3.19): fixed, read-only probes of this machine -
 *    sshd config, listening ports, file permissions, local accounts, firewall,
 *    and installed packages against OSV - and returns findings ranked by
 *    expected loss, plus the gaps for whatever could not be checked.
 *
 *  THE LOCKS, THE SAME DISCIPLINE AS /api/scan (7.9), FOR A DIFFERENT REASON
 *    /api/scan is dangerous because it sends packets to other machines. This
 *    one sends no packets and touches no other host - its risk is the report
 *    itself. A map of where the private keys live, which ports face the
 *    network, and the mode of Sentinel's own .env is exactly what an attacker
 *    wants, so the same locks apply:
 *      1. rejectBearer     no service token may ever run it (registration).
 *      2. requireOperator  a human on the allowlist, in every mode, never
 *                          widened by public demo (registration).
 *      3. HOST_AUDIT_ENABLED   off by default, like every sensitive feature.
 *      4. no caller input     the audit takes no parameters at all (3.15), so
 *                          there is no string a request can influence and the
 *                          probe set is fixed and printable.
 *      5. read-only        no probe writes, installs, or changes a setting.
 *      6. logged before     the attempt is recorded before it runs, so a probe
 *                          that hangs or crashes still leaves a trace.
 *
 *  EDIT THIS FILE WHEN
 *    - the host audit's request or response shape changes (the checks are
 *      3.15-3.19, not here)
 */
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid, getUser } from "../04-http/request.js";
import { HOST_AUDIT_ENABLED } from "../01-config/env.js";
import { auditHost, everyHostProbe } from "../03-detect/host/audit.js";

export async function hostAuditRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);
  const user = getUser(req)?.email;

  // --- Lock 3: the feature switch ----------------------------------------
  if (!HOST_AUDIT_ENABLED)
    return res.status(403).json({
      error:
        "The host self-audit is disabled on this instance. Set " +
        "HOST_AUDIT_ENABLED=true in .env, on the machine you want audited. It " +
        "runs fixed, read-only probes of this host and sends nothing to any " +
        "other machine.",
      // Even when off, show the exact set the feature could run, so the
      // decision to enable it is made against the real list, not a promise.
      probes: everyHostProbe(),
    });

  // BEFORE, NOT AFTER. A probe that hangs or kills the process must still
  // leave a record that the audit was attempted, by whom.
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
    // Ranked by expected loss, exactly like every other finding in the
    // product, so a host finding and a code finding sort on one scale.
    findings: result.findings,
    // The blind spots ride alongside the findings, never dropped: a check
    // that did not run is not a check that passed.
    gaps: result.gaps,
    summary: result.summary,
    // The exact probe set, so the report answers "what did it actually look
    // at" without anybody reconstructing it.
    probes: everyHostProbe(),
  });
}
