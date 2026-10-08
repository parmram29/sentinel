
import type { Request, Response } from "express";
import crypto from "crypto";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { timingSafeCompare } from "../03-security/compare.js";
import { enqueueAudit } from "../02-data/queue.js";
import { auditPullRequest, shouldAudit } from "../06-github/pull-request.js";
import { removeInstallation } from "../02-data/github-installation.js";
import { fileAtRef, hasGithub } from "../06-github/client.js";
import { hasGithubApp, installationToken } from "../06-github/app-auth.js";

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
  const installationId = payload.installation?.id as number | undefined;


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

  // Same credential resolution as auditPullRequest in 06-github/pull-request.ts:
  // an installation on the payload gets a per-installation token, so a
  // multi-tenant installer's PRIVATE repo is readable with only the App
  // installed and no legacy GITHUB_TOKEN configured - this path used to call
  // raw.githubusercontent.com directly with GITHUB_TOKEN only (or no auth at
  // all), which 404s silently on exactly that repo.
  const usingApp = installationId !== undefined && hasGithubApp();
  if (!usingApp && !hasGithub()) {
    siem("WARN", "WEBHOOK_AUDIT_SKIPPED", ip, rid, {
      repo,
      reason: "no GitHub credential, so there is nowhere to read the files from",
    });
    return res.json({ message: "No GitHub credential configured.", branch, pusher });
  }

  let token: string | undefined;
  if (usingApp) {
    try {
      token = await installationToken(installationId!);
    } catch (err) {
      siem("HIGH", "WEBHOOK_AUDIT_FAILED", ip, rid, {
        repo,
        reason: "could not mint installation token",
        error: err instanceof Error ? err.message : String(err),
      });
      return res.json({ message: "Could not authenticate to GitHub." });
    }
  }

  // fileAtRef (06-github/client.ts), not a hand-rolled raw.githubusercontent.com
  // fetch: it already carries the Contents-API auth, timeout and error
  // handling the pull_request path above relies on, and an installation
  // token is only valid against the API host, not the raw content host.
  const fileContents: Array<{ path: string; body: string }> = [];
  for (const file of filesToAudit) {
    const body = await fileAtRef(repo, commitSha, file, token);
    if (body !== null) fileContents.push({ path: file, body: body.slice(0, FILE_CAP) });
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
