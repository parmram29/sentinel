/**
 * ===========================================================================
 *  3.1  IP REPUTATION - strikes, and the block list they lead to
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Tracks suspicious-but-not-fatal behaviour per IP address. Three strikes
 *    and the address is blocked for an hour.
 *
 *  WHY STRIKES RATHER THAN INSTANT BLOCKS
 *    Some signals are damning on their own (touching a honeypot - 3.7) and get
 *    an immediate block. Others are merely odd - one bad token, one rate-limit
 *    trip - and a single instance of them is not proof of anything. Strikes
 *    let those accumulate into a decision instead of punishing a typo.
 *
 *  SCALE (5k users)
 *    These Maps live in THIS process's memory, so blocks and strikes are
 *    per-instance and vanish on restart. Behind a load balancer, an attacker
 *    blocked on one instance is unblocked on the next. Move to Redis with TTLs
 *    (SETEX per IP) so every instance shares one view.
 *
 *  EDIT THIS FILE WHEN
 *    - STRIKE_LIMIT or BLOCK_TTL need tuning
 *    - you move blocking to a shared store
 */
import { siem } from "../02-observability/siem.js";

const blockedIPs = new Map<string, { reason: string; at: number }>();
const strikeMap = new Map<string, number>();

export const STRIKE_LIMIT = 3;
export const BLOCK_TTL = 60 * 60 * 1_000; // one hour

/** Block an address outright. Used for signals that need no second opinion. */
export function blockIP(ip: string, reason: string, rid: string) {
  blockedIPs.set(ip, { reason, at: Date.now() });
  strikeMap.delete(ip);
  siem("CRITICAL", "IP_BLOCKED", ip, rid, { reason });
}

/** Record one suspicious act. The third one blocks the address. */
export function strike(ip: string, reason: string, rid: string) {
  const n = (strikeMap.get(ip) ?? 0) + 1;
  strikeMap.set(ip, n);
  siem("HIGH", "STRIKE", ip, rid, {
    reason,
    strikes: n,
    threshold: STRIKE_LIMIT,
  });
  if (n >= STRIKE_LIMIT)
    blockIP(ip, `Auto-blocked: ${reason} (${n} strikes)`, rid);
}

/**
 * Is this address currently blocked?
 *
 * Expiry is lazy - checked on read rather than swept on a timer - so this is
 * O(1) and needs no background job.
 */
export function isBlocked(ip: string): boolean {
  const b = blockedIPs.get(ip);
  if (!b) return false;
  if (Date.now() - b.at > BLOCK_TTL) {
    blockedIPs.delete(ip);
    return false;
  }
  return true;
}

/** How many addresses are blocked right now. For the dashboard (7.6). */
export function blockedCount(): number {
  return blockedIPs.size;
}
