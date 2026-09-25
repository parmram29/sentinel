
import { envNum, envStr } from "../01-config/env.js";

const NVD_URL = () =>
  envStr("NVD_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0");


const TIMEOUT_MS = () => envNum("NVD_TIMEOUT_MS", 4_000);


const GAP_MS = () => envNum("NVD_GAP_MS", 700);


export function nvdEnabled(): boolean {
  return Boolean(process.env.NVD_API_KEY?.trim());
}


const cache = new Map<string, string | null>();

let lastRequest = 0;

async function pace(): Promise<void> {
  const wait = lastRequest + GAP_MS() - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  lastRequest = Date.now();
}


export async function nvdVector(cve: string): Promise<string | null> {
  if (!nvdEnabled()) return null;
  if (!/^CVE-\d{4}-\d{4,}$/i.test(cve)) return null;

  const key = cve.toUpperCase();
  if (cache.has(key)) return cache.get(key)!;

  await pace();

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(`${NVD_URL()}?cveId=${encodeURIComponent(key)}`, {
      headers: { apiKey: process.env.NVD_API_KEY!.trim() },
      signal: controller.signal,
    });

    if (!res.ok) {
      
      
      
      return null;
    }

    const body = (await res.json()) as any;
    const metrics = body?.vulnerabilities?.[0]?.cve?.metrics;

    
    
    
    const vector =
      metrics?.cvssMetricV31?.[0]?.cvssData?.vectorString ??
      metrics?.cvssMetricV30?.[0]?.cvssData?.vectorString ??
      null;

    cache.set(key, vector ?? null);
    return vector ?? null;
  } catch {
    
    return null;
  } finally {
    clearTimeout(timer);
  }
}


export function resetNvd(): void {
  cache.clear();
  lastRequest = 0;
}
