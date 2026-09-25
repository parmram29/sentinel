
import type { Request, Response, NextFunction } from "express";
import { strike } from "../03-security/reputation.js";
import { getIP, getRid } from "./request.js";
import { hasDatabase, query } from "../02-data/pool.js";
import { operatorStatus } from "../05-auth/access.js";

const store = new Map<string, { count: number; resetAt: number }>();


interface RateLimitOptions {
  skipOperators?: boolean;
}


function refuse(
  req: Request,
  res: Response,
  retryAfterMs: number,
) {
  strike(getIP(req), "RateLimit exceeded", getRid(req));
  res.setHeader("Retry-After", Math.max(1, Math.ceil(retryAfterMs / 1000)).toString());
  return res
    .status(429)
    .json({ error: "Rate limit exceeded. Please wait before retrying." });
}

export function rateLimit(
  maxRequests: number,
  windowMs: number,
  options: RateLimitOptions = {},
) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const ip = getIP(req);
    const now = Date.now();

    
    
    
    if (options.skipOperators && (await operatorStatus(req))) return next();

    if (!hasDatabase()) {
      const record = store.get(ip);

      
      if (!record || now > record.resetAt) {
        store.set(ip, { count: 1, resetAt: now + windowMs });
        return next();
      }
      if (record.count >= maxRequests) {
        return refuse(req, res, record.resetAt - now);
      }
      record.count++;
      return next();
    }

    
    
    
    const windowStart = Math.floor(now / windowMs) * windowMs;
    const key = `${ip}:${req.baseUrl}${req.path}:${windowStart}`;
    const endsAt = new Date(windowStart + windowMs);

    try {
      
      
      
      
      const rows = await query<{ hit_count: number }>(
        `INSERT INTO throttle_bucket (bucket_key, hit_count, window_ends_at)
         VALUES ($1, 1, $2)
         ON CONFLICT ON CONSTRAINT pk_throttle_bucket
         DO UPDATE SET hit_count = throttle_bucket.hit_count + 1
         RETURNING hit_count`,
        [key, endsAt],
      );

      const count = rows[0]?.hit_count ?? 1;
      if (count > maxRequests) {
        return refuse(req, res, endsAt.getTime() - now);
      }
      return next();
    } catch (err) {
      
      
      
      
      
      
      
      
      console.error(
        "[rate-limit] check failed, allowing request:",
        err instanceof Error ? err.message : err,
      );
      return next();
    }
  };
}


export async function sweepThrottleBuckets(): Promise<number> {
  if (!hasDatabase()) return 0;
  const rows = await query<{ bucket_key: string }>(
    "DELETE FROM throttle_bucket WHERE window_ends_at < now() RETURNING bucket_key",
  );
  return rows.length;
}
