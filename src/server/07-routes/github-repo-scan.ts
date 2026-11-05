
/**
 * ===========================================================================
 *  OPERATOR-TRIGGERED WHOLE-REPO SCAN
 * ===========================================================================
 *
 *  WHY THIS IS SEPARATE FROM github-remediate.ts's dependencyScanRoute
 *    That route reads exactly two well-known paths (the lockfiles) and runs
 *    one deterministic check against them. This route does not know in
 *    advance what files exist or how many - it walks the whole tree,
 *    filters it with the same skip-list the upload flow uses, and queues
 *    every accepted file through the full four-detector audit pipeline, the
 *    same one a pasted payload or an uploaded folder goes through. A
 *    different shape of work, so its own file rather than widening that one.
 *
 *  WHY PREVIEW AND RUN ARE TWO SEPARATE ENDPOINTS
 *    A repo can hold hundreds of files, and every one queued costs real
 *    money through the model. The operator sees the file count and an
 *    estimated cost before anything is queued, and has to call the run
 *    endpoint separately to actually spend it - nothing here auto-runs on
 *    the strength of a preview call alone.
 *
 *  WHY THE RUN ENDPOINT RE-DERIVES THE FILE LIST RATHER THAN TRUSTING ONE
 *  THE CLIENT SENDS BACK
 *    A tampered path list could otherwise ask for files the preview never
 *    actually offered. Re-deriving the accepted set server-side from the
 *    same two inputs (installationId, repo, ref) costs one extra GitHub
 *    call and closes that gap for free.
 *
 *  EDIT THIS FILE WHEN
 *    - the skip-list in src/lib/upload-filters.ts changes - both this route
 *      and the upload flow pick it up automatically, nothing here to update.
 *    - the per-request file cap needs to move - see MAX_FILES below, same
 *      number 07-routes/batch.ts applies to an uploaded batch.
 */
import { randomUUID } from "node:crypto";
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { sessionTokenFrom, resolveSession, type SessionIdentity } from "../05-auth/session.js";
import { ownedInstallationToken } from "../06-github/app-auth.js";
import { repoTree, fileAtRef } from "../06-github/client.js";
import { looksBinary, shouldSkipByName } from "../../lib/upload-filters.js";
import { estimateCost, estimateInputTokens } from "../../lib/estimate.js";
import { rateFor } from "../01-config/models.js";
import { MAX_TOKENS } from "../01-config/limits.js";
import { selectModel } from "../06-ai/ladder.js";
import { enqueueAudit } from "../02-data/queue.js";

const MAX_FILES = 200;

// Same local-helper reasoning as github-remediate.ts's currentIdentity:
// requireOperator only carries {email, duty} on req.user, and widening that
// shared contract for the one extra field (analystId) two files need is not
// worth it.
async function currentIdentity(req: Request): Promise<SessionIdentity | null> {
  const token = sessionTokenFrom(req);
  return token ? resolveSession(token) : null;
}

interface AcceptedFile {
  path: string;
  size: number;
}

interface FilteredTree {
  files: AcceptedFile[];
  skippedByFilter: number;
  droppedByCap: number;
  truncated: boolean;
}

async function acceptedFiles(
  token: string,
  repo: string,
  ref: string,
): Promise<FilteredTree> {
  const tree = await repoTree(repo, ref, token);
  const candidates: AcceptedFile[] = [];
  let skippedByFilter = 0;

  for (const entry of tree.files) {
    const name = entry.path.split("/").pop() ?? entry.path;
    if (shouldSkipByName(entry.path, name, entry.size)) {
      skippedByFilter++;
      continue;
    }
    candidates.push({ path: entry.path, size: entry.size });
  }

  const files = candidates.slice(0, MAX_FILES);

  return {
    files,
    skippedByFilter,
    droppedByCap: candidates.length - files.length,
    truncated: tree.truncated,
  };
}

function requestedTarget(req: Request): {
  installationId: number;
  repo: string;
  ref: string;
} | null {
  const installationId = Number(req.body?.installationId);
  const repo = typeof req.body?.repo === "string" ? req.body.repo : null;
  const ref = typeof req.body?.ref === "string" ? req.body.ref : null;
  if (!installationId || !repo || !ref) return null;
  return { installationId, repo, ref };
}


export async function repoScanPreviewRoute(req: Request, res: Response) {
  const user = await currentIdentity(req);
  if (!user) return res.status(401).json({ error: "Authentication required." });

  const target = requestedTarget(req);
  if (!target) {
    return res.status(400).json({ error: "installationId, repo, and ref are required." });
  }

  const token = await ownedInstallationToken(user.analystId, target.installationId);
  if (!token) {
    return res.status(403).json({ error: "That installation is not connected to your account." });
  }

  const { files, skippedByFilter, droppedByCap, truncated } = await acceptedFiles(
    token,
    target.repo,
    target.ref,
  );

  let estimatedTokens = 0;
  let estimatedCostUsd = 0;
  for (const f of files) {
    const model = selectModel(f.size);
    estimatedTokens += estimateInputTokens(f.size) + MAX_TOKENS;
    estimatedCostUsd += estimateCost(f.size, MAX_TOKENS, rateFor(model));
  }

  siem("INFO", "REPO_SCAN_PREVIEWED", getIP(req), getRid(req), {
    user: user.email,
    repo: target.repo,
    ref: target.ref,
    fileCount: files.length,
  });

  res.json({
    repo: target.repo,
    ref: target.ref,
    files,
    fileCount: files.length,
    skippedByFilter,
    droppedByCap,
    truncated,
    estimatedTokens,
    estimatedCostUsd,
  });
}


export async function repoScanRunRoute(req: Request, res: Response) {
  const user = await currentIdentity(req);
  if (!user) return res.status(401).json({ error: "Authentication required." });

  const target = requestedTarget(req);
  if (!target) {
    return res.status(400).json({ error: "installationId, repo, and ref are required." });
  }

  const token = await ownedInstallationToken(user.analystId, target.installationId);
  if (!token) {
    return res.status(403).json({ error: "That installation is not connected to your account." });
  }

  const { files } = await acceptedFiles(token, target.repo, target.ref);
  if (files.length === 0) {
    return res.status(400).json({ error: "No files to scan after filtering." });
  }

  const batchId = randomUUID();
  let queued = 0;
  let skippedBinary = 0;

  for (const file of files) {
    const content = await fileAtRef(target.repo, target.ref, file.path, token);

    if (content === null) continue;
    if (looksBinary(content)) {
      skippedBinary++;
      continue;
    }

    const id = await enqueueAudit({
      batchId,
      engagementRef: null,
      sourceLabel: `${target.repo}:${file.path}`,
      payload: content,
      analystId: user.analystId,
    });
    if (id) queued++;
  }

  siem("INFO", "REPO_SCAN_QUEUED", getIP(req), getRid(req), {
    user: user.email,
    repo: target.repo,
    ref: target.ref,
    batchId,
    queued,
    requested: files.length,
  });

  res.status(202).json({
    batchId,
    queued,
    requested: files.length,
    skippedBinary,
    poll: "/api/audit/batch/status",
  });
}
