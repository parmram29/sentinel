
import dns from "dns/promises";




export function isPrivateAddress(addr: string): boolean {
  const ip = addr.replace(/^::ffff:/, "");

  if (ip.includes(":")) {
    const v6 = ip.toLowerCase();
    return (
      v6 === "::1" || 
      v6 === "::" || 
      /^f[cd]/.test(v6) || 
      /^fe[89ab]/.test(v6) 
    );
  }

  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n > 255))
    return true; 
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 127 || 
    a === 10 || 
    (a === 172 && b >= 16 && b <= 31) || 
    (a === 192 && b === 168) || 
    (a === 169 && b === 254) || 
    (a === 100 && b >= 64 && b <= 127) || 
    a >= 224 
  );
}




export async function assertPublicUrl(raw: string): Promise<URL> {
  const parsed = new URL(raw);
  if (!["http:", "https:"].includes(parsed.protocol))
    throw new Error("Only http/https URLs allowed.");

  const { address } = await dns.lookup(parsed.hostname);
  if (isPrivateAddress(address))
    throw new Error("Private/internal URLs are not allowed.");

  return parsed;
}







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
