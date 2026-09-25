
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { hasDatabase } from "../02-data/pool.js";
import { enqueueAudit, queueDepth } from "../02-data/queue.js";
import { inspectionHistory } from "../02-data/inspection.js";
import { MAX_PAYLOAD } from "../01-config/limits.js";
import { randomUUID } from "node:crypto";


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
      analystId: null, 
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
    
    
    requested: accepted.length,
    poll: "/api/audit/batch/status",
  });
}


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
    
    
    
    
    recent: recent.items,
  });
}
