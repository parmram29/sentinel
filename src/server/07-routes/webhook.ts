
import type { Request, Response } from "express";
import crypto from "crypto";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { timingSafeCompare } from "../03-security/compare.js";
import { enqueueAudit } from "../02-data/queue.js";
import { auditPullRequest, shouldAudit } from "../06-github/pull-request.js";
import { removeInstallation } from "../02-data/github-installation.js";

const AUDITABLE = /\.(ts|tsx|js|jsx|py|go|rb|java|cs|php|tf|yaml|yml|json|toml|sh)$/i;
const MAX_FILES = 10;
const FILE_CAP = 50_000;

export async function webhookRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  const secret = process.env.GITHUB_WEBHOOK_SECRET;
  if (!secret)
    return res.status(503).json({ error: "Webhook not configured." });

  
  const signature = req.headers["x-hub-signature-256"] as string | undefined;
  if (!signature) {
    strike(ip, "Webhook missing signature", rid);
    return res.status(401).json({ error: "Missing signature." });
  }

  const expected =
    "sha256=" +
    crypto.createHmac("sha256", secret).update(req.body).digest("hex");
  if (!timingSafeCompare(expected, signature)) {
    strike(ip, "Webhook invalid signature", rid);
    siem("HIGH", "WEBHOOK_SIG_FAIL", ip, rid, {});
    return res.status(401).json({ error: "Invalid signature." });
  }


  const event = req.headers["x-github-event"] as string;




  if (event === "installation") {
    let body: any;
    try {
      body = JSON.parse(req.body.toString());
    } catch {
      return res.status(400).json({ error: "Invalid JSON payload." });
    }

    if (body.action === "deleted") {
      const installationId = body.installation?.id as number | undefined;
      if (installationId) await removeInstallation(installationId).catch(() => {});
      siem("INFO", "GITHUB_APP_UNINSTALLED", ip, rid, { installationId });
    }


    return res.json({ message: `Installation action '${body.action}' acknowledged.` });
  }






  if (event === "pull_request") {
    let pr: any;
    try {
      pr = JSON.parse(req.body.toString());
    } catch {
      return res.status(400).json({ error: "Invalid JSON payload." });
    }

    if (!shouldAudit(pr.action))
      return res.json({ message: `Action '${pr.action}' needs no audit.` });

    const detail = {
      action: pr.action as string,
      repo: pr.repository?.full_name as string,
      pullNumber: pr.number as number,
      headSha: pr.pull_request?.head?.sha as string,

      installationId: pr.installation?.id as number | undefined,
    };

    if (!detail.repo || !detail.pullNumber || !detail.headSha)
      return res.status(400).json({ error: "Incomplete pull_request payload." });

    
    res.json({ message: "Pull request audit started.", ...detail });

    auditPullRequest(detail).catch((err) =>
      siem("HIGH", "PR_AUDIT_FAILED", ip, rid, {
        repo: detail.repo,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return;
  }

  if (event !== "push")
    return res.status(200).json({ message: `Event '${event}' acknowledged.` });

  // RESUME(github-app-push-token) KNOWN
  //   This push-event path still reads raw.githubusercontent.com directly
  //   with the legacy single GITHUB_TOKEN (or no auth at all for public
  //   repos), unlike the pull_request path above, which resolves a
  //   per-installation token via installationToken() in app-auth.ts. A
  //   multi-tenant installer whose repo is private, with only the App
  //   installed and no legacy GITHUB_TOKEN configured, gets silent 404s
  //   here. Threading payload.installation?.id through to an
  //   installation-token-aware fetch would close this the same way
  //   pull-request.ts already does - the pattern exists, it just has not
  //   been applied to this second code path yet.

  let payload: any;
  try {
    payload = JSON.parse(req.body.toString());
  } catch {
    return res.status(400).json({ error: "Invalid JSON payload." });
  }

  const repo = payload.repository?.full_name;
  const branch = (payload.ref as string)?.replace("refs/heads/", "");
  const commitSha = payload.after;
  const pusher = payload.pusher?.name ?? "unknown";

  
  const changedFiles = new Set<string>();
  for (const commit of payload.commits ?? [])
    [...(commit.added ?? []), ...(commit.modified ?? [])].forEach((f: string) =>
      changedFiles.add(f),
    );

  const filesToAudit = [...changedFiles]
    .filter((f) => AUDITABLE.test(f))
    .slice(0, MAX_FILES);

  if (filesToAudit.length === 0)
    return res.json({ message: "No auditable files.", branch, pusher });

  
  const headers: Record<string, string> = { "User-Agent": "Sentinel-Lite/2.0" };
  if (process.env.GITHUB_TOKEN)
    headers["Authorization"] = `Bearer ${process.env.GITHUB_TOKEN}`;

  
  
  
  
  const fileContents: Array<{ path: string; body: string }> = [];
  for (const file of filesToAudit) {
    try {
      const r = await fetch(
        `https://raw.githubusercontent.com/${repo}/${commitSha}/${file}`,
        { headers },
      );
      if (r.ok)
        fileContents.push({ path: file, body: (await r.text()).slice(0, FILE_CAP) });
    } catch {
      
    }
  }

  if (fileContents.length === 0)
    return res.json({ message: "Could not fetch file contents." });

  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  const batchId = `gh-${commitSha.slice(0, 12)}`;

  res.json({
    message: "Audit queued.",
    repo,
    branch,
    pusher,
    files: filesToAudit,
    commitSha,
    batchId,
  });

  let queued = 0;
  for (const file of fileContents) {
    const jobId = await enqueueAudit({
      batchId,
      engagementRef: null,
      
      
      sourceLabel: `${repo}/${file.path}`,
      payload: file.body,
      analystId: null,
    });
    if (jobId) queued++;
  }

  if (queued === 0) {
    
    
    
    
    siem("WARN", "WEBHOOK_AUDIT_REFUSED", ip, rid, {
      repo,
      branch,
      reason: "queue unavailable, and an unbudgeted audit is not an option",
    });
    return;
  }

  siem("INFO", "WEBHOOK_AUDIT_QUEUED", ip, rid, {
    repo,
    branch,
    commitSha,
    batchId,
    files: queued,
  });
}
