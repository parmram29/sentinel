/**
 * ===========================================================================
 *  5.2  ACCESS CONTROL - the difference between "who" and "may"
 * ===========================================================================
 *
 *  THE DISTINCTION THIS FILE EXISTS TO ENFORCE
 *
 *    AUTHENTICATION  "Who are you?"          A session cookie answers this (5.6).
 *    AUTHORISATION   "What may you do?"      ALLOWED_OPERATORS answers this.
 *
 *  SUPABASE IS GONE
 *    Authentication used to be a third-party service. It is now argon2id
 *    (5.5) plus a sessions table (5.6) this project designed. The
 *    authorisation boundary below is unchanged, because it was never the part
 *    Supabase was doing.
 *
 *  THE BUG THAT MADE IT MATTER (MUST-FIX severity)
 *    The original code accepted ANY valid Supabase session as full access. But
 *    Supabase signup is open to the internet by default - so anyone could
 *    register and instantly become a full operator.
 *
 *    Combined with the command-injection flaw (3.6), that produced a complete
 *    remote-code-execution path reachable by any stranger who clicked "sign
 *    up". Neither finding was remarkable alone. Noticing that they COMBINE is
 *    the part that mattered.
 *
 *  FAIL CLOSED
 *    An empty ALLOWED_OPERATORS denies EVERYONE. A misconfiguration that locks
 *    you out is recoverable; one that lets the world in is not.
 *
 *  THE TWO GATES
 *    requireOperator   privileged routes. Never widened by public demo mode.
 *    allowAnalysis     audit and URL scan. Operators always pass; anonymous
 *                      callers pass too when PUBLIC_DEMO is on, and are marked
 *                      isPublic so routes apply the smaller limits.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a route that needs a different level of access
 *    - you introduce roles beyond "operator" and "visitor"
 */
import type { Request, Response, NextFunction } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { envList } from "../01-config/env.js";
import { resolveSession, sessionTokenFrom } from "./session.js";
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

/** The authorisation boundary. Empty means nobody is authorised. */
export const ALLOWED_OPERATORS = new Set(
  envList("ALLOWED_OPERATORS", "").map((e) => e.toLowerCase()),
);

export function isOperatorEmail(email: string | undefined | null): boolean {
  return Boolean(email && ALLOWED_OPERATORS.has(email.toLowerCase()));
}

/**
 * Resolve the caller from their session cookie. Never throws.
 *
 * WHAT REPLACED WHAT
 *   This used to ask Supabase. It now reads access_grant (5.6), which means
 *   the identity, the authorisation list and the revocation are all things
 *   this project owns and can explain.
 */
export async function resolveUser(
  req: Request,
): Promise<{ email: string; duty: string } | null> {
  if (!hasDatabase()) return null;
  const token = sessionTokenFrom(req);
  if (!token) return null;
  const identity = await resolveSession(token);
  return identity ? { email: identity.email, duty: identity.duty } : null;
}

/** Resolve the caller and say whether they are an operator. Never throws. */
export async function operatorStatus(req: Request): Promise<boolean> {
  try {
    const user = await resolveUser(req);
    return isOperatorEmail(user?.email);
  } catch {
    return false; // an unreadable session is simply not an operator here
  }
}

// ---------------------------------------------------------------------------
// 5.2.1  Privileged routes
// ---------------------------------------------------------------------------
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

// ---------------------------------------------------------------------------
// 5.2.2  Analysis routes
// ---------------------------------------------------------------------------
export async function allowAnalysis(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const user = await resolveUser(req);

  // Operators: full limits, cost detail visible.
  if (isOperatorEmail(user?.email)) {
    req.user = user as never;
    req.isPublic = false;
    return next();
  }

  // Not an operator, and the demo is closed.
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

  // Demo visitor. Admit only if the WORST CASE for this request still fits the
  // budget, so the cap holds even when a request turns out to be expensive.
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
