/**
 * ===========================================================================
 *  5.4  BEARER TOKENS - letting programs in, and keeping them out of /execute
 * ===========================================================================
 *
 *  WHAT THIS ADDS
 *    A second way to authenticate: `Authorization: Bearer snt_...`, checked
 *    against SERVICE_TOKEN (5.3) rather than against a Supabase session.
 *
 *  TWO CREDENTIALS, ONE HEADER
 *    Both a session JWT and a service token arrive as `Bearer <something>`,
 *    which is a real hazard rather than a tidy coincidence. The `snt_` prefix
 *    is what tells them apart, and 5.1 now declines a `snt_` value instead of
 *    sending it to Supabase.
 *
 *    That mattered more than it looks. Without the guard, a valid service
 *    token was handed to Supabase, rejected, and earned the caller an IP
 *    STRIKE - so an MCP client using a perfectly good token would block its
 *    own address on the third request, with nothing in the logs pointing at
 *    the cause.
 *
 *    "This is not a session" and "this session is invalid" are different
 *    answers. Only the second deserves a strike.
 *
 *  THE ASYMMETRY THIS FILE ENCODES
 *    A token may run an audit. A token may NEVER run a command.
 *
 *    Command execution has been operator-only, behind a real human login, for
 *    the life of this project. No token scope permits it (5.3) and the
 *    database refuses to store one that claims to (migration 140) - but
 *    rejectBearer below is a third, cheaper lock right at the door, because
 *    the cost of being wrong here is remote code execution and the cost of an
 *    extra four-line middleware is nothing.
 *
 *  EDIT THIS FILE WHEN
 *    - a route needs a new scope
 *    - the token header format changes
 */
import type { Request, Response, NextFunction } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { hasScope, verifyToken, type Scope } from "./token.js";
import { hasDatabase } from "../02-data/pool.js";
import { allowAnalysis } from "./access.js";

const MARKER = "snt_";

/** The raw service token on this request, if one was presented. */
function presentedToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) return null;
  const value = header.slice(7).trim();
  return value.startsWith(MARKER) ? value : null;
}

/**
 * Resolve a service token, if one was presented.
 *
 * WHY AN ABSENT TOKEN IS NOT AN ERROR
 *   This runs on routes that also accept a human session and, in demo mode,
 *   anonymous callers. Its job is to answer "is there a token, and is it
 *   good", not to decide whether the request may proceed. That decision
 *   belongs to the gate below, which knows what the route requires.
 *
 * WHY A BAD TOKEN IS REFUSED HERE RATHER THAN IGNORED
 *   Falling through to anonymous access would mean a revoked token silently
 *   downgrades to demo limits instead of failing. The operator who revoked it
 *   would see the calls continuing and reasonably conclude revocation was
 *   broken.
 */
export async function bearerAuth(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const raw = presentedToken(req);
  if (!raw) return next();

  if (!hasDatabase()) {
    return res.status(503).json({
      error: "Service tokens require a database, and DATABASE_URL is not set.",
    });
  }

  const identity = await verifyToken(raw);
  if (!identity) {
    // Deliberately one message for revoked, expired and never-issued. Telling
    // a caller which one would confirm whether they had guessed a real token.
    siem("HIGH", "TOKEN_REJECTED", getIP(req), getRid(req), {
      prefix: raw.slice(0, MARKER.length + 8),
      path: req.path,
    });
    return res.status(401).json({
      error: "This token is not valid. It may have been revoked or expired.",
    });
  }

  req.token = identity;
  next();
}

/**
 * The gate for analysis routes: a scoped token, or whatever 5.2 allows.
 *
 * WHY THE TWO PATHS ARE COMPOSED HERE RATHER THAN INSIDE allowAnalysis
 *   allowAnalysis reasons about people: operators, demo visitors, budgets. A
 *   token is not a person and has none of those questions. Teaching one
 *   function both vocabularies would make it harder to read and easier to get
 *   wrong; composing them keeps each one about a single idea.
 */
export function requireScopeOrSession(scope: Scope) {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!req.token) return allowAnalysis(req, res, next);

    if (!hasScope(req.token, scope)) {
      siem("HIGH", "TOKEN_SCOPE_DENIED", getIP(req), getRid(req), {
        tokenId: req.token.tokenId,
        required: scope,
        held: req.token.scopes,
        path: req.path,
      });
      return res.status(403).json({
        error:
          `This token does not carry the "${scope}" scope. ` +
          `Scopes are fixed when a token is minted and cannot be widened at ` +
          `runtime - mint a new token if this is genuinely needed.`,
      });
    }

    // A token is never a demo visitor: it belongs to a named operator and
    // gets the full limits, not the public ones.
    req.isPublic = false;
    next();
  };
}

/**
 * Refuse a service token outright. For routes no program may reach.
 *
 * THE THIRD LOCK
 *   No scope permits command execution (5.3), and migration 140 refuses to
 *   store a token that claims one. This is still worth writing, because the
 *   two locks above both live in places a future change could plausibly touch
 *   for an unrelated reason, and the cost of being wrong on this particular
 *   route is remote code execution.
 *
 *   Four lines against that outcome is not paranoia, it is arithmetic.
 */
export function rejectBearer(req: Request, res: Response, next: NextFunction) {
  if (req.token) {
    siem("CRITICAL", "TOKEN_ON_OPERATOR_ROUTE", getIP(req), getRid(req), {
      tokenId: req.token.tokenId,
      path: req.path,
    });
    return res.status(403).json({
      error:
        "Service tokens cannot reach this endpoint. It requires an " +
        "authenticated operator session, and always will.",
    });
  }
  next();
}
