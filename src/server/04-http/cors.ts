/**
 * ===========================================================================
 *  4.5  CORS - which websites may call this API from a browser
 * ===========================================================================
 *
 *  THE COMMON MISUNDERSTANDING
 *    CORS does not protect your server. Anyone can call your API with curl,
 *    and no header changes that. CORS protects your USERS: it stops a
 *    malicious page at evil.example reading responses from your API using the
 *    visitor's logged-in session.
 *
 *    The browser enforces it. The server only states the policy.
 *
 *  WHY Expose-Headers IS HERE
 *    A browser hides every custom response header from JavaScript unless the
 *    server names it. The audit route returns cost and token counts in
 *    headers (7.1), so without this list the front end would receive them and
 *    be unable to read them - a genuinely baffling bug to debug.
 *
 *  EDIT THIS FILE WHEN
 *    - you deploy to a new origin (set ALLOWED_ORIGIN, do not edit this list)
 *    - you add a custom X- response header the UI must read
 */
import type { Request, Response, NextFunction } from "express";

const ALLOWED_ORIGINS = new Set([
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  ...(process.env.ALLOWED_ORIGIN ? [process.env.ALLOWED_ORIGIN] : []),
]);

const EXPOSED_HEADERS = [
  "X-Audit-Cost-Usd",
  "X-Audit-Input-Tokens",
  "X-Audit-Output-Tokens",
  "X-Audit-Model",
  "X-Audit-Path",
  "X-Request-Id",
].join(", ");

export function corsMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    // Tell caches this response varies by Origin, or one visitor's allowed
    // response could be served to a visitor from a different origin.
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Expose-Headers", EXPOSED_HEADERS);
  res.setHeader("Access-Control-Max-Age", "86400");

  // A preflight asks permission and expects no body.
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
}
