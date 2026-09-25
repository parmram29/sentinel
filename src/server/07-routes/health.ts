
import type { Request, Response } from "express";
import { hasDatabase, query } from "../02-data/pool.js";


const PROBE_TIMEOUT_MS = 2_000;

type Dependency = "up" | "down" | "not_configured";


async function probeDatabase(): Promise<Dependency> {
  if (!hasDatabase()) return "not_configured";

  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      query("SELECT 1"),
      new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("timeout")), PROBE_TIMEOUT_MS);
      }),
    ]);
    return "up";
  } catch {
    
    return "down";
  } finally {
    
    
    if (timer) clearTimeout(timer);
  }
}


export async function healthRoute(req: Request, res: Response) {
  
  
  
  
  if (req.query.probe === "live") {
    res.status(200).json({ status: "ok" });
    return;
  }

  const database = await probeDatabase();

  
  
  
  
  const ready = database !== "down";

  res.status(ready ? 200 : 503).json({
    status: ready ? "ok" : "degraded",
    database,
  });
}
