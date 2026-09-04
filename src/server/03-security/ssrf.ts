/**
 * ===========================================================================
 *  3.3  SSRF GUARD - stop the server fetching private addresses on request
 * ===========================================================================
 *
 *  THE ATTACK (Server-Side Request Forgery)
 *    You cannot reach a company's internal network. Their server can. So you
 *    ask their server to fetch a URL for you, and point it inward. The classic
 *    target is http://169.254.169.254/ - the cloud metadata service, which
 *    hands out the machine's cloud credentials to anything asking from inside.
 *
 *  WHY STRING MATCHING IS NOT ENOUGH
 *    The original guard compared hostnames against a blocklist. Three ways past
 *    it, all of which this module closes:
 *
 *      1. Encode the address     http://2130706433/  IS 127.0.0.1
 *      2. Point DNS inward       a public name resolving to a private address
 *      3. Redirect after check   public URL -> 302 -> 169.254.169.254
 *
 *    So: resolve the name to an actual address and judge THAT (2.3.2), and
 *    re-run the check on every redirect hop (3.3.3).
 *
 *  USED BY
 *    7.2 routes/url-scan.ts
 *
 *  EDIT THIS FILE WHEN
 *    - a new address range must be blocked or allowed
 *    - the redirect hop limit needs changing
 */
import dns from "dns/promises";

// ---------------------------------------------------------------------------
// 3.3.1  Is this address one we must never fetch?
// ---------------------------------------------------------------------------
export function isPrivateAddress(addr: string): boolean {
  const ip = addr.replace(/^::ffff:/, "");

  if (ip.includes(":")) {
    const v6 = ip.toLowerCase();
    return (
      v6 === "::1" || // loopback
      v6 === "::" || // unspecified
      /^f[cd]/.test(v6) || // unique local  fc00::/7
      /^fe[89ab]/.test(v6) // link-local    fe80::/10
    );
  }

  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n > 255))
    return true; // unparseable - refuse rather than guess
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 127 || // loopback
    a === 10 || // private
    (a === 172 && b >= 16 && b <= 31) || // private
    (a === 192 && b === 168) || // private
    (a === 169 && b === 254) || // link-local, incl. metadata 169.254.169.254
    (a === 100 && b >= 64 && b <= 127) || // carrier-grade NAT
    a >= 224 // multicast / reserved
  );
}

// ---------------------------------------------------------------------------
// 3.3.2  Resolve the name, then judge the address
// ---------------------------------------------------------------------------
export async function assertPublicUrl(raw: string): Promise<URL> {
  const parsed = new URL(raw);
  if (!["http:", "https:"].includes(parsed.protocol))
    throw new Error("Only http/https URLs allowed.");

  const { address } = await dns.lookup(parsed.hostname);
  if (isPrivateAddress(address))
    throw new Error("Private/internal URLs are not allowed.");

  return parsed;
}

// ---------------------------------------------------------------------------
// 3.3.3  Follow redirects by hand, checking each hop
// ---------------------------------------------------------------------------
// fetch() follows redirects itself, so a public URL can still land on an
// internal one with nobody looking. redirect:"manual" hands the 3xx back so
// each destination can be revalidated before it is requested.
export async function safeFetch(
  rawUrl: string,
  init: RequestInit,
  maxHops = 3,
): Promise<globalThis.Response> {
  let current = rawUrl;
  for (let hop = 0; hop <= maxHops; hop++) {
    await assertPublicUrl(current);
    const res = await fetch(current, { ...init, redirect: "manual" });
    if (res.status < 300 || res.status >= 400) return res;

    const location = res.headers.get("location");
    if (!location) return res;
    current = new URL(location, current).toString();
  }
  throw new Error("Too many redirects.");
}
