/**
 * ===========================================================================
 *  4.1  REQUEST IDENTITY - who is asking, and which request is this
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Stamps every request with a unique id, and provides the two accessors
 *    every other layer uses: getIP() and getRid().
 *
 *  WHY A REQUEST ID
 *    One request touches a dozen modules and can produce log lines from all of
 *    them. Without a shared id you cannot tell which lines belong together.
 *    It also goes back to the caller in X-Request-Id, so a user reporting
 *    "the audit failed" can quote an id that finds the exact trace.
 *
 *  WHY getIP() STRIPS ::ffff:
 *    Node reports IPv4 addresses over an IPv6 socket as "::ffff:1.2.3.4".
 *    Left alone, the same visitor would appear as two different addresses to
 *    the rate limiter and the block list.
 *
 *  SEE ALSO
 *    8.1 sets Express's "trust proxy" from TRUST_PROXY_HOPS, which decides
 *    whether req.ip may be taken from a header. Get that wrong and every
 *    IP-based control in the app can be bypassed.
 */
import type { Request, Response, NextFunction } from "express";
import crypto from "crypto";

export function attachRequestId(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const rid = crypto.randomUUID();
  (req as any).rid = rid;
  res.setHeader("X-Request-Id", rid);
  next();
}

export function getRid(req: Request): string {
  return (req as any).rid ?? "no-rid";
}

export function getIP(req: Request): string {
  return (req.ip ?? req.socket.remoteAddress ?? "unknown").replace(
    /^::ffff:/,
    "",
  );
}

/** True when the request was admitted as an anonymous demo visitor (5.2). */
export function isPublicRequest(req: Request): boolean {
  return (req as any).isPublic === true;
}

/** The Supabase user attached by 5.2, or null for an anonymous visitor. */
export function getUser(req: Request): { email?: string } | null {
  return (req as any).user ?? null;
}
