
import { siem } from "../02-observability/siem.js";
import { hasDatabase, query } from "../02-data/pool.js";
import { IS_DEVELOPMENT } from "../01-config/env.js";

const blockedIPs = new Map<string, { reason: string; at: number }>();
const strikeMap = new Map<string, number>();

export const STRIKE_LIMIT = 3;
export const BLOCK_TTL = 60 * 60 * 1_000; 


function isDevLoopback(ip: string): boolean {
  if (!IS_DEVELOPMENT) return false;
  return ip === "::1" || ip === "::ffff:127.0.0.1" || ip.startsWith("127.");
}


export function blockIP(ip: string, reason: string, rid: string) {
  if (isDevLoopback(ip)) {
    siem("INFO", "BLOCK_SKIPPED_DEV_LOOPBACK", ip, rid, { reason });
    return;
  }
  siem("CRITICAL", "IP_BLOCKED", ip, rid, { reason });

  
  
  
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
    
    
    
    console.error(
      "[reputation] could not persist block:",
      err instanceof Error ? err.message : err,
    );
  });
}


export function strike(ip: string, reason: string, rid: string) {
  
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


export async function isBlocked(ip: string): Promise<boolean> {
  
  
  
  if (isDevLoopback(ip)) return false;

  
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


export function resetLocalReputation(): void {
  blockedIPs.clear();
  strikeMap.clear();
}
