/**
 * ===========================================================================
 *  3.2  CROWDSEC - ask a shared threat feed about an address
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Optionally checks an IP against CrowdSec's community threat intelligence.
 *    Answers are cached for an hour so a busy attacker costs one lookup.
 *
 *  WHY IT FAILS OPEN - AND WHY IT LOGS
 *    If the feed is unreachable, this returns "not blocked" and lets the
 *    request through. A threat-intel outage must not take the whole app down.
 *
 *    But it used to do that SILENTLY, which is worse than having no control at
 *    all: a security control that is quietly off looks exactly like one that
 *    is on and finding nothing. Every failure is now logged as
 *    CROWDSEC_UNAVAILABLE, so a disabled control is a visible one.
 *
 *  EDIT THIS FILE WHEN
 *    - you switch threat-intel providers
 *    - you decide to fail CLOSED instead (think hard first)
 */
import { siem } from "../02-observability/siem.js";

const cache = new Map<string, { blocked: boolean; at: number }>();
const CACHE_TTL = 60 * 60 * 1_000;

export async function crowdSecCheck(ip: string, rid: string): Promise<boolean> {
  const cached = cache.get(ip);
  if (cached && Date.now() - cached.at < CACHE_TTL) return cached.blocked;

  const apiKey = process.env.CROWDSEC_API_KEY;
  if (!apiKey) return false; // not configured - not an error

  try {
    const res = await fetch(`https://cti.api.crowdsec.net/v2/smoke/${ip}`, {
      headers: { "X-Api-Key": apiKey, "User-Agent": "Sentinel-Lite/2.0" },
    });
    if (!res.ok) {
      siem("WARN", "CROWDSEC_UNAVAILABLE", ip, rid, { status: res.status });
      return false;
    }
    const data = await res.json();
    const blocked =
      data.reputation === "malicious" || data.reputation === "suspicious";
    cache.set(ip, { blocked, at: Date.now() });
    if (blocked)
      siem("HIGH", "CROWDSEC_BLOCK", ip, rid, {
        reputation: data.reputation,
        scores: data.scores,
      });
    return blocked;
  } catch (err: any) {
    siem("WARN", "CROWDSEC_UNAVAILABLE", ip, rid, { error: err?.message });
    return false;
  }
}

export const crowdSecEnabled = () => Boolean(process.env.CROWDSEC_API_KEY);
