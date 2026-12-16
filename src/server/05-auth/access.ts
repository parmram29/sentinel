
import type { Request, Response, NextFunction } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { envList } from "../01-config/env.js";
import { resolveSession, sessionTokenFrom } from "./session.js";
import { resolveTenantSession, tenantSessionTokenFrom } from "./tenant-session.js";
import { hasDatabase } from "../02-data/pool.js";
import {
  PUBLIC_DEMO,
  PUBLIC_DAILY_BUDGET_USD,
} from "../01-config/limits.js";
import { PUBLIC_MODEL } from "../01-config/models.js";
import {
  budgetRemaining,
  publicSpentUsd,
  worstCaseCost,
} from "../06-ai/budget.js";


// A function, not a Set computed once at module load: this module is only
// ever imported once per process in production, so the two read the same
// either way there - but a once-only read is wrong for anything that sets
// ALLOWED_OPERATORS at test time, since ES module imports are evaluated
// before the importing file's own top-level statements run. A test file
// that does process.env.ALLOWED_OPERATORS = "..." textually above its
// imports still loses the race: this module (pulled in transitively through
// one of those imports) would already have read the env var, and read it
// empty. Re-reading on every call sidesteps the ordering question entirely.
export function allowedOperators(): Set<string> {
  return new Set(envList("ALLOWED_OPERATORS", "").map((e) => e.toLowerCase()));
}

export function isOperatorEmail(email: string | undefined | null): boolean {
  return Boolean(email && allowedOperators().has(email.toLowerCase()));
}


export async function resolveUser(
  req: Request,
): Promise<{ email: string; duty: string } | null> {
  if (!hasDatabase()) return null;
  const token = sessionTokenFrom(req);
  if (!token) return null;
  const identity = await resolveSession(token);
  return identity ? { email: identity.email, duty: identity.duty } : null;
}


export async function operatorStatus(req: Request): Promise<boolean> {
  try {
    const user = await resolveUser(req);
    return isOperatorEmail(user?.email);
  } catch {
    return false; 
  }
}




export async function requireOperator(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const user = await resolveUser(req);
  if (!user) return res.status(401).json({ error: "Authentication required." });

  if (!isOperatorEmail(user.email)) {
    siem("HIGH", "UNAUTHORIZED_OPERATOR", getIP(req), getRid(req), {
      user: user.email ?? "unknown",
      path: req.path,
    });
    return res
      .status(403)
      .json({ error: "This account is not authorized for Sentinel." });
  }

  req.user = user as never;
  next();
}




export async function allowAnalysis(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const user = await resolveUser(req);


  if (isOperatorEmail(user?.email)) {
    req.user = user as never;
    req.isPublic = false;
    return next();
  }

  // A signed-in tenant is neither the operator nor an anonymous visitor -
  // their own quota or BYOK key pays, so none of the PUBLIC_DEMO gating
  // below applies to them, on or off. Checked before that gate for
  // exactly that reason: a tenant must be let through even when
  // PUBLIC_DEMO is false.
  const tenant = await resolveTenant(req);
  if (tenant) {
    req.tenant = tenant as never;
    req.isPublic = false;
    return next();
  }


  if (!PUBLIC_DEMO) {
    if (user) {
      siem("HIGH", "UNAUTHORIZED_OPERATOR", getIP(req), getRid(req), {
        user: user.email ?? "unknown",
        path: req.path,
      });
      return res
        .status(403)
        .json({ error: "This account is not authorized for Sentinel." });
    }
    return res.status(401).json({ error: "Authentication required." });
  }

  
  
  const payloadChars =
    typeof req.body?.inputCode === "string" ? req.body.inputCode.length : 0;

  if (worstCaseCost(payloadChars, PUBLIC_MODEL) > budgetRemaining()) {
    siem("WARN", "PUBLIC_BUDGET_EXHAUSTED", getIP(req), getRid(req), {
      budget: PUBLIC_DAILY_BUDGET_USD,
      spent: Number(publicSpentUsd().toFixed(4)),
    });
    return res.status(429).json({
      error:
        "The public demo has reached its daily limit. Please try again tomorrow.",
    });
  }

  req.user = (user ?? null) as never;
  req.isPublic = true;
  next();
}




// A TENANT, NOT AN OPERATOR - see tenant-session.ts's header for why this
// resolves through a completely separate cookie/table rather than sharing
// resolveUser's. Never call isOperatorEmail/requireOperator on a tenant's
// identity, or the reverse: the two must stay unable to answer for each
// other even by accident.
export async function resolveTenant(
  req: Request,
): Promise<{ tenantId: number; githubLogin: string } | null> {
  if (!hasDatabase()) return null;
  const token = tenantSessionTokenFrom(req);
  if (!token) return null;
  const identity = await resolveTenantSession(token);
  return identity
    ? { tenantId: identity.tenantId, githubLogin: identity.githubLogin }
    : null;
}


export async function requireTenant(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const tenant = await resolveTenant(req);
  if (!tenant) {
    return res.status(401).json({ error: "Sign in with GitHub to continue." });
  }

  req.tenant = tenant as never;
  next();
}
