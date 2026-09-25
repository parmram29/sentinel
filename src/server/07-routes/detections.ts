
import type { Request, Response } from "express";
import { getIP, getRid } from "../04-http/request.js";
import { siem } from "../02-observability/siem.js";
import { hasDatabase } from "../02-data/pool.js";
import { detectFromDatabase } from "../03-ingest/detect.js";


const DEFAULT_WINDOW_MIN = 1440;
const MAX_WINDOW_MIN = 43_200; 

export async function detectionsRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  if (!hasDatabase())
    return res.status(503).json({
      error:
        "Detections run over stored events, which need a database. Set " +
        "DATABASE_URL and run npm run migrate.",
    });

  const raw = Number(req.query.sinceMinutes);
  const sinceMinutes = Number.isFinite(raw)
    ? Math.min(Math.max(Math.trunc(raw), 1), MAX_WINDOW_MIN)
    : DEFAULT_WINDOW_MIN;

  try {
    const result = await detectFromDatabase(sinceMinutes);
    return res.json(result);
  } catch (err: any) {
    siem("HIGH", "DETECTIONS_FAILED", ip, rid, { error: err?.message ?? String(err) });
    return res.status(500).json({ error: "Failed to run detections." });
  }
}
