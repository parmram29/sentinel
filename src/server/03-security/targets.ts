/**
 * ===========================================================================
 *  3.13  SCAN TARGETS - what this machine is permitted to point a scanner at
 * ===========================================================================
 *
 *  THIS IS A LEGAL BOUNDARY BEFORE IT IS A TECHNICAL ONE
 *    Port scanning a host you do not own or have written permission to test
 *    is, depending on jurisdiction, unauthorised access to a computer system.
 *    In the UK that is the Computer Misuse Act 1990; in the US the CFAA. It
 *    is not a grey area that good intentions resolve, and "I was testing my
 *    coursework" is not a defence anybody wants to rely on.
 *
 *    So the default is that NOTHING outside your own network can be scanned.
 *    Reaching the wider internet takes a deliberate entry in
 *    SCAN_ALLOWED_TARGETS, which is a sentence somebody has to write down
 *    rather than a checkbox they can click past.
 *
 *  WHY A TYPO SHOULD NOT BE ABLE TO DO THIS
 *    The realistic failure is not malice. It is 192.168.1.1 typed as
 *    19.216.8.1, which belongs to somebody else and is scanned before anybody
 *    notices. An allowlist catches that; an "are you sure?" dialog does not.
 *
 *  ===========================================================================
 *  WHY HOSTNAMES ARE RESOLVED AND EVERY ANSWER CHECKED
 *  ===========================================================================
 *    A hostname is not a target, it is a question whose answer can change.
 *    "myserver.local" may resolve to a private address today and a public one
 *    tomorrow, and a name under somebody else's control can point wherever
 *    they like - which is the same trick that makes SSRF work.
 *
 *    So a hostname is resolved and EVERY address it returns is checked. One
 *    public answer among four private ones refuses the whole target, because
 *    a scanner handed a name will use whichever address it resolves for
 *    itself.
 *
 *  EDIT THIS FILE WHEN
 *    - a range needs permanently blocking (add it to NEVER)
 */
import dns from "node:dns/promises";
import net from "node:net";
import { envList } from "../01-config/env.js";

export interface TargetDecision {
  allowed: boolean;
  /** A sentence for the operator, not a code. */
  reason: string;
  /** What the name resolved to, when it was a name. */
  addresses: string[];
}

/** Parse "a.b.c.d/nn" into a matcher. IPv4 only; IPv6 ranges are handled below. */
function inCidr(ip: string, cidr: string): boolean {
  const [range, bitsRaw] = cidr.split("/");
  const bits = Number(bitsRaw ?? 32);
  if (net.isIPv4(ip) !== true || net.isIPv4(range) !== true) return false;
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;

  const toInt = (a: string) =>
    a.split(".").reduce((acc, oct) => (acc << 8) + Number(oct), 0) >>> 0;

  // A /0 mask cannot be produced by shifting 32 bits in JavaScript, which
  // shifts modulo 32 and would yield 0xFFFFFFFF - the opposite of the
  // intended "match everything".
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(range) & mask);
}

/**
 * Ranges that are never scannable, whatever the configuration says.
 *
 * These are not "public" so a private-address check would wave them through,
 * and each is a way to make the machine attack itself or its own platform.
 */
const NEVER: Array<{ cidr: string; why: string }> = [
  // CLOUD METADATA. The single most valuable target on any hosted machine:
  // it serves credentials to anything that can reach it, with no
  // authentication, and it is link-local so it looks "internal".
  { cidr: "169.254.169.254/32", why: "the cloud instance metadata service" },
  { cidr: "169.254.0.0/16", why: "link-local, which includes metadata services" },
  // Not a host. Depending on the stack it means "every local address".
  { cidr: "0.0.0.0/8", why: "not a routable host address" },
  // Multicast and reserved. Scanning these sprays traffic across a network.
  { cidr: "224.0.0.0/4", why: "multicast" },
  { cidr: "240.0.0.0/4", why: "reserved" },
];

/** Ranges scannable without any configuration: your own network. */
const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"];

function classifyAddress(ip: string): { ok: boolean; reason: string } {
  for (const entry of NEVER)
    if (inCidr(ip, entry.cidr))
      return { ok: false, reason: `${ip} is ${entry.why}, which is never scannable` };

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    // Loopback and unique-local. Everything else in v6 is treated as public,
    // which is the safe direction to be wrong in.
    if (lower === "::1") return { ok: true, reason: "IPv6 loopback" };
    if (/^f[cd]/.test(lower)) return { ok: true, reason: "IPv6 unique local address" };
    return { ok: false, reason: `${ip} is a public IPv6 address` };
  }

  for (const cidr of PRIVATE)
    if (inCidr(ip, cidr)) return { ok: true, reason: `${ip} is in ${cidr}` };

  return { ok: false, reason: `${ip} is a public address` };
}

/**
 * The operator's explicit permission list.
 *
 * Entries may be a hostname, an address, or a CIDR. This is where a lab range
 * or a VPS you own goes - deliberately in the environment file rather than in
 * the interface, so granting it is an edit somebody makes on purpose.
 */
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

/**
 * Shape check before anything is resolved.
 *
 * Rejects the ranges and wildcards nmap accepts - "192.168.1.0/24" is a
 * legitimate nmap target and an illegitimate one here, because the point of
 * this file is that a human named a host on purpose.
 */
function looksLikeSingleHost(target: string): boolean {
  if (net.isIP(target)) return true;
  // A hostname: letters, digits, hyphens and dots. No slashes (CIDR), no
  // commas or dashes between octets (nmap ranges), no spaces.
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

  // Resolve first, then judge. A name is a question, and the answer is what a
  // scanner will actually send packets to.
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

  // NEVER wins over the allowlist. An operator cannot opt into scanning the
  // metadata service by naming it, because the reason it is blocked is not
  // about permission.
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

  // EVERY address must pass, not merely one. A scanner given a name picks an
  // address itself, so a single public answer makes the whole target unsafe.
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
