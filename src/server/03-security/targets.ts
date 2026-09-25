
import dns from "node:dns/promises";
import net from "node:net";
import { envList } from "../01-config/env.js";

export interface TargetDecision {
  allowed: boolean;
  
  reason: string;
  
  addresses: string[];
}


function inCidr(ip: string, cidr: string): boolean {
  const [range, bitsRaw] = cidr.split("/");
  const bits = Number(bitsRaw ?? 32);
  if (net.isIPv4(ip) !== true || net.isIPv4(range) !== true) return false;
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;

  const toInt = (a: string) =>
    a.split(".").reduce((acc, oct) => (acc << 8) + Number(oct), 0) >>> 0;

  
  
  
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(range) & mask);
}


const NEVER: Array<{ cidr: string; why: string }> = [
  
  
  
  { cidr: "169.254.169.254/32", why: "the cloud instance metadata service" },
  { cidr: "169.254.0.0/16", why: "link-local, which includes metadata services" },
  
  { cidr: "0.0.0.0/8", why: "not a routable host address" },
  
  { cidr: "224.0.0.0/4", why: "multicast" },
  { cidr: "240.0.0.0/4", why: "reserved" },
];


const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"];

function classifyAddress(ip: string): { ok: boolean; reason: string } {
  for (const entry of NEVER)
    if (inCidr(ip, entry.cidr))
      return { ok: false, reason: `${ip} is ${entry.why}, which is never scannable` };

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    
    
    if (lower === "::1") return { ok: true, reason: "IPv6 loopback" };
    if (/^f[cd]/.test(lower)) return { ok: true, reason: "IPv6 unique local address" };
    return { ok: false, reason: `${ip} is a public IPv6 address` };
  }

  for (const cidr of PRIVATE)
    if (inCidr(ip, cidr)) return { ok: true, reason: `${ip} is in ${cidr}` };

  return { ok: false, reason: `${ip} is a public address` };
}


function allowlisted(target: string, addresses: string[]): boolean {
  const allow = envList("SCAN_ALLOWED_TARGETS", "");

  for (const entry of allow) {
    const e = entry.trim().toLowerCase();
    if (!e) continue;
    if (e === target.toLowerCase()) return true;
    if (addresses.some((ip) => ip === e)) return true;
    if (e.includes("/") && addresses.some((ip) => inCidr(ip, e))) return true;
  }
  return false;
}


function looksLikeSingleHost(target: string): boolean {
  if (net.isIP(target)) return true;
  
  
  return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(
    target,
  );
}

export async function checkTarget(target: string): Promise<TargetDecision> {
  const trimmed = (target ?? "").trim();

  if (!trimmed) return { allowed: false, reason: "No target given.", addresses: [] };

  if (trimmed.length > 253)
    return { allowed: false, reason: "Target is too long to be a hostname.", addresses: [] };

  if (!looksLikeSingleHost(trimmed))
    return {
      allowed: false,
      reason:
        "Only a single host is accepted - one address or one hostname. " +
        "Ranges and CIDR blocks are refused so that a scan is always something " +
        "somebody named deliberately.",
      addresses: [],
    };

  
  
  let addresses: string[];
  if (net.isIP(trimmed)) {
    addresses = [trimmed];
  } else {
    try {
      const results = await dns.lookup(trimmed, { all: true });
      addresses = results.map((r) => r.address);
    } catch {
      return {
        allowed: false,
        reason: `${trimmed} does not resolve, so there is nothing to scan.`,
        addresses: [],
      };
    }
  }

  if (addresses.length === 0)
    return { allowed: false, reason: `${trimmed} resolved to no addresses.`, addresses };

  
  
  
  for (const ip of addresses) {
    for (const entry of NEVER)
      if (inCidr(ip, entry.cidr))
        return {
          allowed: false,
          reason: `${trimmed} resolves to ${ip}, ${entry.why}.`,
          addresses,
        };
  }

  if (allowlisted(trimmed, addresses))
    return {
      allowed: true,
      reason: `Permitted by SCAN_ALLOWED_TARGETS.`,
      addresses,
    };

  
  
  const verdicts = addresses.map(classifyAddress);
  const bad = verdicts.find((v) => !v.ok);

  if (bad)
    return {
      allowed: false,
      reason:
        `${bad.reason}. Sentinel only scans your own network by default. ` +
        `To permit this host, add it to SCAN_ALLOWED_TARGETS in .env - and ` +
        `only if you own it or have written authorisation to test it.`,
      addresses,
    };

  return { allowed: true, reason: verdicts[0].reason, addresses };
}
