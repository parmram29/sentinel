/**
 * ===========================================================================
 *  7.10  POST /api/audit/batch - many files, queued
 * ===========================================================================
 *
 *  WHY THIS EXISTS SEPARATELY FROM /api/audit
 *    /api/audit is synchronous and stays that way: one file takes seconds,
 *    the caller wants the answer, and holding the connection is the simplest
 *    thing that works.
 *
 *    Twenty files is a different problem. Done in one request it times out,
 *    loses everything already paid for if the process restarts, abandons the
 *    remaining files when one fails, and shows no progress. So a batch is
 *    ACCEPTED here and worked through in the background.
 *
 *    Two endpoints because there are genuinely two shapes of request, not
 *    because one is a newer version of the other.
 *
 *  202, NOT 200
 *    Nothing has been audited when this responds. 202 Accepted is the code
 *    that says "understood, not done" - and using 200 would tell a client the
 *    work had finished, which is exactly the misunderstanding that makes
 *    async APIs painful.
 *
 *  EDIT THIS FILE WHEN
 *    - batch limits change
 *    - progress needs to report something else
 */
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { hasDatabase } from "../02-data/pool.js";
import { enqueueAudit, queueDepth } from "../02-data/queue.js";
import { inspectionHistory } from "../02-data/inspection.js";
import { MAX_PAYLOAD } from "../01-config/limits.js";
import { randomUUID } from "node:crypto";

/** More than this in one batch is a mistake, not a request. */
const MAX_FILES = 200;

interface IncomingFile {
  path?: unknown;
  code?: unknown;
}

export async function batchRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  if (!hasDatabase()) {
    return res.status(503).json({
      error:
        "Batch audits need a database, because a queue that does not survive " +
        "a restart is not a queue. Set DATABASE_URL, or audit files one at a " +
        "time with /api/audit.",
    });
  }

  const files = Array.isArray(req.body?.files) ? (req.body.files as IncomingFile[]) : null;
  if (!files || files.length === 0) {
    return res.status(400).json({ error: "Send a files array of { path, code }." });
  }
  if (files.length > MAX_FILES) {
    return res.status(413).json({
      error: `A batch may hold at most ${MAX_FILES} files. Split it.`,
    });
  }

  // Validate EVERY file before queuing ANY of them. Queuing the first ten and
  // then rejecting the eleventh leaves a half-submitted batch that the caller
  // did not ask for and cannot easily undo.
  const accepted: Array<{ path: string | null; code: string }> = [];
  for (const [i, f] of files.entries()) {
    if (typeof f?.code !== "string" || f.code.length === 0) {
      return res.status(400).json({ error: `File ${i} has no code.` });
    }
    if (f.code.length > MAX_PAYLOAD) {
      return res.status(413).json({
        error: `File ${i} (${typeof f.path === "string" ? f.path : "unnamed"}) is over the ${MAX_PAYLOAD} character limit.`,
      });
    }
    accepted.push({
      path: typeof f.path === "string" ? f.path.slice(0, 300) : null,
      code: f.code,
    });
  }

  const batchId = randomUUID();
  const engagementRef =
    typeof req.body?.engagementRef === "string" ? req.body.engagementRef : null;

  const queued: string[] = [];
  for (const file of accepted) {
    const id = await enqueueAudit({
      batchId,
      engagementRef,
      sourceLabel: file.path,
      payload: file.code,
      analystId: null, // set once Phase 2's identity reaches the queue
    });
    if (id) queued.push(id);
  }

  siem("INFO", "BATCH_QUEUED", ip, rid, {
    batchId,
    files: queued.length,
    requested: accepted.length,
  });

  res.status(202).json({
    batchId,
    queued: queued.length,
    // Named plainly, because the difference matters to a caller deciding
    // whether to retry: some files may not have been accepted by the queue.
    requested: accepted.length,
    poll: "/api/audit/batch/status",
  });
}

/**
 * GET /api/audit/batch/status - how the queue is doing.
 *
 * Deliberately reports the QUEUE, not one batch. Per-batch progress would
 * mean a batches table and a row updated on every job completion, which is
 * real work for a screen that mostly needs to answer "is it still going".
 * Recent inspections plus queue depth answers that, and the honest limitation
 * is written down rather than hidden.
 */
export async function batchStatusRoute(_req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.status(503).json({ error: "Batch audits need a database." });
  }

  const depth = await queueDepth();
  const recent = await inspectionHistory(null, 10, 0);

  res.json({
    queue: depth ?? {
      queued: 0, active: 0, retrying: 0, failed: 0, completed: 0, live: false,
    },
    // `retrying` is jobs waiting out a backoff. Reported separately from
    // `failed` because one is the system working as designed and the other
    // needs a person. `live` says whether these are a real read or pg-boss's
    // periodic snapshot.
    recent: recent.items,
  });
}
