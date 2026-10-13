
import type { Request, Response } from "express";
import { hasDatabase } from "../02-data/pool.js";
import {
  inspectionByRef,
  inspectionHistory,
  searchWeaknesses,
  weaknessCategories,
} from "../02-data/inspection.js";

const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 100;


function readLimit(raw: unknown): number {
  const n = Number.parseInt(String(raw ?? ""), 10);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_LIMIT;
  return Math.min(n, MAX_LIMIT);
}

function readOffset(raw: unknown): number {
  const n = Number.parseInt(String(raw ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

export async function historyRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    
    
    
    
    return res.json({
      total: 0,
      items: [],
      available: false,
      note: "Server-side history requires DATABASE_URL. The browser's local history is unaffected.",
    });
  }

  const limit = readLimit(req.query.limit);
  const offset = readOffset(req.query.offset);

  
  
  
  
  const page = await inspectionHistory(null, limit, offset);

  res.json({
    ...page,
    available: true,
    limit,
    offset,
    hasMore: offset + page.items.length < page.total,
    nextOffset: offset + page.items.length,
  });
}

// A tenant's own history, never the operator-facing "everything" view
// historyRoute gives: analystId stays null (an operator didn't ask for
// this), tenantId is the signed-in tenant and nothing else - req.tenant
// is only ever present here because requireTenant already resolved it.
export async function tenantHistoryRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.json({
      total: 0,
      items: [],
      available: false,
      note: "Server-side history requires DATABASE_URL.",
    });
  }

  const limit = readLimit(req.query.limit);
  const offset = readOffset(req.query.offset);
  const page = await inspectionHistory(null, limit, offset, req.tenant!.tenantId);

  res.json({
    ...page,
    available: true,
    limit,
    offset,
    hasMore: offset + page.items.length < page.total,
    nextOffset: offset + page.items.length,
  });
}

export async function historyItemRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.status(404).json({ error: "Server-side history is not enabled." });
  }

  const found = await inspectionByRef(req.params.ref);
  if (!found) {


    return res.status(404).json({ error: "No such inspection." });
  }

  res.json({ ref: found.ref, ...found.report });
}

// A tenant's own inspection detail, scoped the same way tenantHistoryRoute
// is - a ref that exists but belongs to someone else reads as 404, same
// as tenantTriageRoute's reasoning for not distinguishing "wrong id" from
// "someone else's id". Each finding in the report carries
// weaknessIdentityId/triage (inspection.ts's weaknessesFor), which is what
// lets the client's history screen offer a triage control per finding.
export async function tenantHistoryItemRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.status(404).json({ error: "Server-side history is not enabled." });
  }

  const found = await inspectionByRef(req.params.ref, req.tenant!.tenantId);
  if (!found) {
    return res.status(404).json({ error: "No such inspection." });
  }

  res.json({ ref: found.ref, ...found.report });
}





export async function searchRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.status(503).json({ error: "Search requires a database." });
  }

  const q = typeof req.query.q === "string" ? req.query.q.trim() : "";
  if (!q) {
    
    
    
    return res.json({
      total: 0,
      items: [],
      categories: await weaknessCategories(),
      query: "",
    });
  }

  
  if (q.length > 200) {
    return res.status(400).json({ error: "Search text is too long." });
  }

  const limit = readLimit(req.query.limit);
  const offset = readOffset(req.query.offset);
  const page = await searchWeaknesses(q, limit, offset);

  res.json({
    ...page,
    query: q,
    limit,
    offset,
    hasMore: offset + page.items.length < page.total,
    nextOffset: offset + page.items.length,
  });
}
