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
 *  THE SCALE NOTE THIS FILE USED TO CARRY, NOW ACTED ON
 *    "Counters live in THIS process's memory, so the effective limit
 *     multiplies by instance count - 10/min across 4 instances is 40/min."
 *
 *    With DATABASE_URL set, counters live in throttle_bucket (migration 050),
 *    so the limit written in the configuration is the limit that is actually
 *    enforced, however many instances are running.
 *
 *  THE BUCKET KEY, AND WHY THE WINDOW IS IN IT
 *    `<address>:<route>:<window start>`. Putting the window start in the KEY
 *    rather than in a column means a new window is a NEW ROW, so there is no
 *    reset step at all - nothing has to notice that a window ended and zero a
 *    counter. Old rows simply stop being addressed, and a sweep removes them
 *    later.
 *
 *    That removes a whole class of bug: a reset that races with an increment,
 *    or fails, or runs on one instance and not another.
 *
 *  THE COST, STATED PLAINLY
 *    This is slower than the Map. Every throttled request now makes a
 *    database round trip. At this service's traffic that is irrelevant; at
 *    serious volume it is the first thing to move to a purpose-built store.
 *    Writing that down now is cheaper than discovering it later.
 *
 *  EDIT THIS FILE WHEN
 *    - you move to a shared store
 *    - (to change the actual limits, edit RATE_LIMITS in 1.2)
 */
import type { Request, Response, NextFunction } from "express";
import { strike } from "../03-security/reputation.js";
import { getIP, getRid } from "./request.js";
import { hasDatabase, query } from "../02-data/pool.js";
import { operatorStatus } from "../05-auth/access.js";

const store = new Map<string, { count: number; resetAt: number }>();

/**
 * Options for a limiter. `skipOperators` lets an authenticated operator past
 * the count entirely - used on the audit routes, where the request-count limit
 * is an ANONYMOUS abuse guard and an operator's real ceiling is the dollar
 * budget (6.2). Without it, an operator auditing a folder of their own files
 * hit "Stopped after 10 files" on their own tool.
 */
interface RateLimitOptions {
  skipOperators?: boolean;
}

/** Refuse the request, having already decided it is over the limit. */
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

    // An authenticated operator is not the abuse case this limit defends
    // against, and their spend is already bounded by the budget governor. Let
    // them past the count so a batch of their own files is not throttled.
    if (options.skipOperators && (await operatorStatus(req))) return next();

    if (!hasDatabase()) {
      const record = store.get(ip);

      // First request, or the previous window has expired - start a new one.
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

    // The window start is floored to a multiple of windowMs, so every
    // instance computes the SAME key for the same moment without any of them
    // having to agree on when the window began.
    const windowStart = Math.floor(now / windowMs) * windowMs;
    const key = `${ip}:${req.baseUrl}${req.path}:${windowStart}`;
    const endsAt = new Date(windowStart + windowMs);

    try {
      // Increment and read the new value in ONE statement. Read-then-write
      // would let a burst of simultaneous requests all read the same count
      // and all decide they were under the limit - the same race the budget
      // governor (6.2) and the strike counter (3.1) close the same way.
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
      // FAIL OPEN, deliberately, and for the same reason as the block lookup
      // in 3.1: refusing every request because the database blinked turns a
      // storage problem into a total outage, including for whoever is trying
      // to fix it. A rate limiter exists to shape load, not to be the thing
      // that takes the service down.
      //
      // The budget governor (6.2) is the opposite case and fails CLOSED,
      // because the harm there is real money rather than extra load.
      console.error(
        "[rate-limit] check failed, allowing request:",
        err instanceof Error ? err.message : err,
      );
      return next();
    }
  };
}

/**
 * Delete expired buckets. Called on a timer by 08-app.
 *
 * A table nothing ever deletes from grows without limit, and these rows are
 * pure garbage within the minute. The index on window_ends_at (migration 050)
 * exists for exactly this statement.
 */
export async function sweepThrottleBuckets(): Promise<number> {
  if (!hasDatabase()) return 0;
  const rows = await query<{ bucket_key: string }>(
    "DELETE FROM throttle_bucket WHERE window_ends_at < now() RETURNING bucket_key",
  );
  return rows.length;
}
