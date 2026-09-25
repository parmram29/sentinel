
import type { Request, Response, NextFunction } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { hasScope, verifyToken, type Scope } from "./token.js";
import { hasDatabase } from "../02-data/pool.js";
import { allowAnalysis } from "./access.js";

const MARKER = "snt_";


function presentedToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) return null;
  const value = header.slice(7).trim();
  return value.startsWith(MARKER) ? value : null;
}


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

    
    
    req.isPublic = false;
    next();
  };
}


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
