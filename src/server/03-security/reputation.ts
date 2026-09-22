/**
 * ===========================================================================
 *  3.1  IP REPUTATION - strikes, and the block list they lead to
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Tracks suspicious-but-not-fatal behaviour per address. Three strikes and
 *    the address is blocked for an hour.
 *
 *  WHY STRIKES RATHER THAN INSTANT BLOCKS
 *    Some signals are damning on their own (touching a honeypot - 3.7) and
 *    earn an immediate block. Others are merely odd - one bad token, one
 *    rate-limit trip - and a single instance of them proves nothing. Strikes
 *    let those accumulate into a decision instead of punishing a typo.
 *
 *  THE SCALE NOTE THIS FILE USED TO CARRY, NOW ACTED ON
 *    "These Maps live in THIS process's memory, so blocks and strikes are
 *     per-instance and vanish on restart. Behind a load balancer, an attacker
 *     blocked on one instance is unblocked on the next."
 *
 *    Both are now false when DATABASE_URL is set. State lives in
 *    origin_reputation (migration 040), so a block survives a deploy and is
 *    seen by every instance at once.
 *
 *  THE SEAM
 *    No database configured -> the Maps below, exactly as before.
 *    Database configured    -> PostgreSQL.
 *
 *    Rolling back is unsetting one environment variable, not a deploy. That
 *    is the whole reason the old code is kept rather than deleted.
 *
 *  WHY THE INCREMENT IS ONE STATEMENT
 *    Read-then-write would let two simultaneous strikes both read 2 and both
 *    write 3, so an address earning its third strike would sit at three for
 *    ever. The upsert increments and returns the new value in one statement,
 *    with no gap for a second request to slip into. Same idea as the budget
 *    (6.2) and the throttle (4.3): never separate a check from the action it
 *    authorises.
 *
 *  EDIT THIS FILE WHEN
 *    - STRIKE_LIMIT or BLOCK_TTL need tuning
 *    - blocking needs a different backing store
 */
import { siem } from "../02-observability/siem.js";
import { hasDatabase, query } from "../02-data/pool.js";
import { IS_DEVELOPMENT } from "../01-config/env.js";

const blockedIPs = new Map<string, { reason: string; at: number }>();
const strikeMap = new Map<string, number>();

export const STRIKE_LIMIT = 3;
export const BLOCK_TTL = 60 * 60 * 1_000; // one hour

/**
 * The machine talking to itself, in every form the socket reports it.
 *
 *  WHY LOOPBACK IS EXEMPT IN DEVELOPMENT, AND ONLY THERE
 *    Under `npm run dev` the only client is the operator at their own
 *    keyboard. A burst of "Audit all" tripped the rate limiter three times and
 *    auto-blocked 127.0.0.1 for an hour - persisted to the database, so a
 *    restart did not clear it - locking the owner out of their own tool with a
 *    symptom ("the model stopped working") that pointed nowhere near the cause.
 *
 *    It is NOT exempt in production. Behind a reverse proxy with trust-proxy
 *    misconfigured, EVERY request can arrive as 127.0.0.1, and a blanket
 *    loopback pass there would switch the defence off for the whole internet.
 *    Keyed to IS_DEVELOPMENT (exactly NODE_ENV=development), so tests - which
 *    run as NODE_ENV=test - keep the production behaviour.
 */
function isDevLoopback(ip: string): boolean {
  if (!IS_DEVELOPMENT) return false;
  return ip === "::1" || ip === "::ffff:127.0.0.1" || ip.startsWith("127.");
}

/** Block an address outright. Used for signals that need no second opinion. */
export function blockIP(ip: string, reason: string, rid: string) {
  if (isDevLoopback(ip)) {
    siem("INFO", "BLOCK_SKIPPED_DEV_LOOPBACK", ip, rid, { reason });
    return;
  }
  siem("CRITICAL", "IP_BLOCKED", ip, rid, { reason });

  // The in-memory copy is written EVEN WHEN a database is configured. It is
  // the fast path for isBlocked() below, and it means a block takes effect on
  // this instance the instant it is decided rather than one round trip later.
  blockedIPs.set(ip, { reason, at: Date.now() });
  strikeMap.delete(ip);

  if (!hasDatabase()) return;

  void query(
    `INSERT INTO origin_reputation
       (origin_address, strike_count, barred_from, barred_until, bar_reason)
     VALUES ($1, 0, now(), now() + ($2 || ' milliseconds')::interval, $3)
     ON CONFLICT ON CONSTRAINT pk_origin_reputation
     DO UPDATE SET strike_count   = 0
                 , barred_from    = now()
                 , barred_until   = now() + ($2 || ' milliseconds')::interval
                 , bar_reason     = $3
                 , last_change_at = now()`,
    [ip, String(BLOCK_TTL), reason],
  ).catch((err) => {
    // The in-memory block above still holds on this instance, so the caller
    // is refused either way. What is lost is durability, and that is worth a
    // loud line rather than a failed request.
    console.error(
      "[reputation] could not persist block:",
      err instanceof Error ? err.message : err,
    );
  });
}

/**
 * Record one suspicious act. The third one blocks the address.
 *
 * WHY THIS RETURNS void DESPITE DOING ASYNCHRONOUS WORK
 *   Nothing awaits a strike. It is called from error paths all over the tree,
 *   several of them synchronous, and none of them changes what it does based
 *   on the resulting count. Keeping the signature synchronous meant this
 *   change touched no caller at all.
 *
 *   The asynchronous work is wrapped so a failure is reported and dropped
 *   rather than becoming an unhandled rejection, which in modern Node would
 *   crash the process - a database hiccup taking down the server through the
 *   STRIKE COUNTER would be an unfortunate way to learn this.
 */
export function strike(ip: string, reason: string, rid: string) {
  // The operator's own machine in dev: log it, never count it (see isDevLoopback).
  if (isDevLoopback(ip)) {
    siem("INFO", "STRIKE_SKIPPED_DEV_LOOPBACK", ip, rid, { reason });
    return;
  }
  if (!hasDatabase()) {
    const n = (strikeMap.get(ip) ?? 0) + 1;
    strikeMap.set(ip, n);
    siem("HIGH", "STRIKE", ip, rid, { reason, strikes: n, threshold: STRIKE_LIMIT });
    if (n >= STRIKE_LIMIT) blockIP(ip, `Auto-blocked: ${reason} (${n} strikes)`, rid);
    return;
  }

  void (async () => {
    const rows = await query<{ strike_count: number }>(
      `INSERT INTO origin_reputation (origin_address, strike_count)
       VALUES ($1, 1)
       ON CONFLICT ON CONSTRAINT pk_origin_reputation
       DO UPDATE SET strike_count   = origin_reputation.strike_count + 1
                   , last_change_at = now()
       RETURNING strike_count`,
      [ip],
    );

    const n = rows[0]?.strike_count ?? 1;
    siem("HIGH", "STRIKE", ip, rid, { reason, strikes: n, threshold: STRIKE_LIMIT });
    if (n >= STRIKE_LIMIT) blockIP(ip, `Auto-blocked: ${reason} (${n} strikes)`, rid);
  })().catch((err) => {
    console.error(
      "[reputation] could not record strike:",
      err instanceof Error ? err.message : err,
    );
  });
}

/**
 * Is this address currently blocked?
 *
 * WHY THIS ONE IS async WHEN THE OTHERS ARE NOT
 *   strike() and blockIP() RECORD something. This DECIDES something - it is
 *   the gate in front of every request - so its answer has to be correct
 *   before the request proceeds. Fire-and-forget is fine for a fact; it is
 *   not fine for a verdict.
 *
 *   Only ipGuard (4.2) calls it, and that was already an async middleware, so
 *   awaiting it changed one line.
 *
 * WHY EXPIRY IS LAZY
 *   Checked on read rather than swept on a timer. No background job, and an
 *   expired bar simply stops matching - `barred_until > now()` is evaluated
 *   by the database, so there is no clock skew between instances to reason
 *   about.
 *
 * WHY A DATABASE FAILURE FAILS OPEN HERE, AND WHY THAT IS DEFENSIBLE
 *   If the query throws, this returns false and the request proceeds.
 *
 *   Failing CLOSED would be the reflex, and it would mean a database blip
 *   locks out every user of the service, including the operator trying to fix
 *   it - a self-inflicted outage triggered by exactly the moment things are
 *   already going wrong.
 *
 *   The cost of failing open is bounded: the in-memory map below is checked
 *   first and is unaffected by the database, so an address blocked by THIS
 *   instance stays blocked regardless. What is lost is the shared view, for
 *   as long as the outage lasts. That is a smaller harm than the alternative,
 *   and it is a decision rather than an oversight.
 */
export async function isBlocked(ip: string): Promise<boolean> {
  // Dev loopback is never barred - including by a block persisted BEFORE this
  // exemption existed, so pulling the fix and restarting frees a locked-out
  // operator without hand-editing the database.
  if (isDevLoopback(ip)) return false;

  // Fast path, and the fallback that makes failing open safe.
  const local = blockedIPs.get(ip);
  if (local) {
    if (Date.now() - local.at <= BLOCK_TTL) return true;
    blockedIPs.delete(ip);
  }

  if (!hasDatabase()) return false;

  try {
    const rows = await query<{ blocked: boolean }>(
      `SELECT (barred_until IS NOT NULL AND barred_until > now()) AS blocked
         FROM origin_reputation
        WHERE origin_address = $1`,
      [ip],
    );
    return rows[0]?.blocked === true;
  } catch (err) {
    console.error(
      "[reputation] block lookup failed, allowing request:",
      err instanceof Error ? err.message : err,
    );
    return false;
  }
}

/** How many addresses are blocked right now. For the dashboard (7.6). */
export async function blockedCount(): Promise<number> {
  if (!hasDatabase()) return blockedIPs.size;
  try {
    const rows = await query<{ n: string }>(
      `SELECT count(*)::text AS n
         FROM origin_reputation
        WHERE barred_until IS NOT NULL
          AND barred_until > now()`,
    );
    return Number(rows[0]?.n ?? 0);
  } catch {
    return blockedIPs.size;
  }
}

/** Forget everything held in this process. For tests only. */
export function resetLocalReputation(): void {
  blockedIPs.clear();
  strikeMap.clear();
}
