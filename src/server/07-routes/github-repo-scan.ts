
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


// Fetching a file from GitHub and queueing it are each one network/DB round
// trip; doing that one file at a time for up to MAX_FILES files, inside the
// request handler, used to mean the HTTP response did not come back until
// every single fetch had finished in sequence. For anything but a tiny repo
// that is long enough to cross a platform request timeout (worse yet right
// after a free-tier instance wakes from sleep), which shows up client-side
// as a generic "could not reach the server" with nothing to point at why.
// A handful of workers pulling from a shared cursor fetches several files
// at once instead of one at a time - still bounded, so a very large repo
// cannot open an unbounded number of connections to GitHub at once.
const SCAN_FETCH_CONCURRENCY = 5;

async function fetchAndEnqueue(
  repo: string,
  ref: string,
  token: string,
  files: AcceptedFile[],
  batchId: string,
  analystId: number,
  email: string,
  ip: string,
  rid: string,
): Promise<void> {
  let queued = 0;
  let skippedBinary = 0;
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < files.length) {
      const file = files[cursor++];
      const content = await fileAtRef(repo, ref, file.path, token);
      if (content === null) continue;
      if (looksBinary(content)) {
        skippedBinary++;
        continue;
      }

      const id = await enqueueAudit({
        batchId,
        engagementRef: null,
        sourceLabel: `${repo}:${file.path}`,
        payload: content,
        analystId,
      });
      if (id) queued++;
    }
  }

  await Promise.all(
    Array.from({ length: Math.min(SCAN_FETCH_CONCURRENCY, files.length) }, worker),
  );

  siem("INFO", "REPO_SCAN_QUEUED", ip, rid, {
    user: email,
    repo,
    ref,
    batchId,
    queued,
    requested: files.length,
    skippedBinary,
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
  const ip = getIP(req);
  const rid = getRid(req);

  // Respond now - fetching and queueing every file happens after this,
  // unawaited, so the client never waits on however long that takes. The
  // existing /api/audit/batch/status poll (already wired to the stat tiles)
  // is the real progress signal; this response is only "the request was
  // accepted," same as it would be for a browser-uploaded batch.
  res.status(202).json({
    batchId,
    requested: files.length,
    poll: "/api/audit/batch/status",
  });

  void fetchAndEnqueue(
    target.repo,
    target.ref,
    token,
    files,
    batchId,
    user.analystId,
    user.email,
    ip,
    rid,
  );
}
