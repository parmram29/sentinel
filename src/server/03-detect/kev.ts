
import fs from "node:fs";
import path from "node:path";
import { envStr } from "../01-config/env.js";

export interface KevEntry {
  cve: string;
  vendorProject: string;
  product: string;
  name: string;
  dateAdded: string;
  
  dueDate: string;
  requiredAction: string;
  
  ransomware: boolean;
}

export interface KevCatalogue {
  version: string;
  released: string;
  entries: Map<string, KevEntry>;
}


export function kevPath(): string {
  return envStr("KEV_PATH", path.join(process.cwd(), "data", "kev.json"));
}

let cache: KevCatalogue | null = null;
let loaded = false;


export function kevCatalogue(): KevCatalogue | null {
  if (loaded) return cache;
  loaded = true;

  let raw: string;
  try {
    raw = fs.readFileSync(kevPath(), "utf8");
  } catch {
    
    
    return (cache = null);
  }

  try {
    const parsed = JSON.parse(raw) as {
      catalogVersion?: string;
      dateReleased?: string;
      vulnerabilities?: Array<Record<string, unknown>>;
    };

    const entries = new Map<string, KevEntry>();
    for (const v of parsed.vulnerabilities ?? []) {
      const cve = String(v.cveID ?? "").toUpperCase();
      if (!cve) continue;
      entries.set(cve, {
        cve,
        vendorProject: String(v.vendorProject ?? ""),
        product: String(v.product ?? ""),
        name: String(v.vulnerabilityName ?? ""),
        dateAdded: String(v.dateAdded ?? ""),
        dueDate: String(v.dueDate ?? ""),
        requiredAction: String(v.requiredAction ?? ""),
        
        ransomware: String(v.knownRansomwareCampaignUse ?? "").toLowerCase() === "known",
      });
    }

    return (cache = {
      version: String(parsed.catalogVersion ?? "unknown"),
      released: String(parsed.dateReleased ?? "unknown"),
      entries,
    });
  } catch (err: any) {
    
    
    
    console.warn(
      `[Sentinel] ${kevPath()} could not be parsed, so the KEV signal is off: ${err?.message ?? err}`,
    );
    return (cache = null);
  }
}


export function kevEntryFor(id: string | null | undefined): KevEntry | null {
  if (!id) return null;
  const catalogue = kevCatalogue();
  if (!catalogue) return null;
  return catalogue.entries.get(String(id).trim().toUpperCase()) ?? null;
}


export function resetKev(): void {
  cache = null;
  loaded = false;
}
