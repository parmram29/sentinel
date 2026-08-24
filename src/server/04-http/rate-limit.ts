/**
 * ===========================================================================
 *  4.3  RATE LIMITER - a fixed window per address
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Allows N requests per address per window. Exceeding it earns a strike
 *    (3.1), so a caller who keeps hammering eventually gets blocked outright.
 *
 *  THE ALGORITHM - fixed window, and its known flaw
 *    Each address gets a counter and a reset time. This is the simplest
 *    correct approach, and it has one honest weakness: a caller can send N
 *    requests at the very end of one window and N more at the start of the
 *    next, achieving 2N in a short burst.
 *
 *    A sliding window or token bucket fixes that. Neither is worth the
 *    complexity here, because the real spend ceiling is the dollar budget
 *    (6.2), not the request count.
 *
 *  SCALE (5k users)
 *    Counters live in THIS process's memory, so the effective limit multiplies
 *    by instance count - 10/min across 4 instances is 40/min. Use a shared
 *    store (Redis INCR + EXPIRE) or an edge rate limiter.
 *
 *  EDIT THIS FILE WHEN
 *    - you move to a shared store
 *    - (to change the actual limits, edit RATE_LIMITS in 1.2)
 */
import type { Request, Response, NextFunction } from "express";
import { strike } from "../03-security/reputation.js";
import { getIP, getRid } from "./request.js";

const store = new Map<string, { count: number; resetAt: number }>();

export function rateLimit(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const ip = getIP(req);
    const now = Date.now();
    const record = store.get(ip);

    // First request, or the previous window has expired - start a new one.
    if (!record || now > record.resetAt) {
      store.set(ip, { count: 1, resetAt: now + windowMs });
      return next();
    }

    if (record.count >= maxRequests) {
      strike(ip, "RateLimit exceeded", getRid(req));
      res.setHeader(
        "Retry-After",
        Math.ceil((record.resetAt - now) / 1000).toString(),
      );
      return res
        .status(429)
        .json({ error: "Rate limit exceeded. Please wait before retrying." });
    }

    record.count++;
    next();
  };
}
