
import { siem } from "../02-observability/siem.js";

const cache = new Map<string, { blocked: boolean; at: number }>();
const CACHE_TTL = 60 * 60 * 1_000;

export async function crowdSecCheck(ip: string, rid: string): Promise<boolean> {
  const cached = cache.get(ip);
  if (cached && Date.now() - cached.at < CACHE_TTL) return cached.blocked;

  const apiKey = process.env.CROWDSEC_API_KEY;
  if (!apiKey) return false; 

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
