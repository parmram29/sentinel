// Reads claims out of a token. Holds no token of its own.
export function claimsOf(token: string): Record<string, unknown> {
  const [, payload] = token.split(".");
  if (!payload) throw new Error("malformed token");
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
}

export function isExpired(token: string, now = Date.now()): boolean {
  const exp = claimsOf(token).exp;
  return typeof exp === "number" && exp * 1000 < now;
}
