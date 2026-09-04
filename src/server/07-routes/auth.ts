/**
 * ===========================================================================
 *  7.9  AUTH ROUTES - sign in, sign out, who am I
 * ===========================================================================
 *
 *  WHAT REPLACES WHAT
 *    Supabase answered "who are you?" (5.1). These routes answer it now,
 *    against the analyst and access_grant tables this project designed.
 *
 *  NO PUBLIC SIGNUP, AND THE BUG THAT SETTLED IT
 *    There is no /api/auth/register. Accounts are created by an operator with
 *    shell access (npm run analyst).
 *
 *    The original Supabase setup had signup open to the internet by default,
 *    and the code treated any valid session as full access - so anyone could
 *    register and instantly become an operator. Combined with the command
 *    injection that existed at the time, that was a complete remote code
 *    execution path reachable by a stranger clicking "sign up".
 *
 *    Neither flaw was remarkable alone. Noticing they COMBINE is the lesson,
 *    and the conclusion is that this tool has no business accepting
 *    self-registration at all.
 *
 *  EDIT THIS FILE WHEN
 *    - the login response shape changes
 *    - a second factor is added
 */
import type { Request, Response } from "express";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "../03-security/reputation.js";
import { hasDatabase, query } from "../02-data/pool.js";
import { hashPassword, needsRehash, verifyPassword } from "../05-auth/password.js";
import {
  clearSessionCookie,
  issueSession,
  resolveSession,
  revokeAllSessions,
  revokeSession,
  sessionCookie,
  sessionTokenFrom,
} from "../05-auth/session.js";

/**
 * A hash of a password nobody has, used when the email does not exist.
 *
 * WHY THIS IS HERE
 *   If a missing account returns immediately and a real one spends 80ms
 *   hashing, the response TIME tells an attacker which emails are registered.
 *   That is user enumeration, and it needs no error message to leak - only a
 *   stopwatch.
 *
 *   Verifying against a dummy hash makes both paths cost the same. The
 *   comparison always fails; the point is that it takes just as long to fail.
 */
let DUMMY_HASH: string | null = null;
async function dummyHash(): Promise<string> {
  DUMMY_HASH ??= await hashPassword("a password that is not anybody's, ever");
  return DUMMY_HASH;
}

function isSecureRequest(req: Request): boolean {
  return req.secure || req.protocol === "https";
}

// ---------------------------------------------------------------------------
//  7.9.1  POST /api/auth/login
// ---------------------------------------------------------------------------
export async function loginRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);

  if (!hasDatabase()) {
    return res.status(503).json({
      error: "Authentication requires a database. DATABASE_URL is not set.",
    });
  }

  const email = typeof req.body?.email === "string" ? req.body.email.trim() : "";
  const password = typeof req.body?.password === "string" ? req.body.password : "";

  if (!email || !password) {
    return res.status(400).json({ error: "Email and password are required." });
  }

  const rows = await query<{
    analyst_id: string;
    email_address: string;
    secret_digest: string;
    duty: string;
  }>(
    `SELECT analyst_id, email_address, secret_digest, duty
       FROM analyst
      WHERE email_address = $1`,
    [email],
  );

  const analyst = rows[0];

  // Always verify SOMETHING, so a missing account costs the same as a wrong
  // password. See dummyHash above.
  const ok = await verifyPassword(
    analyst?.secret_digest ?? (await dummyHash()),
    password,
  );

  if (!analyst || !ok) {
    strike(ip, "Failed login", rid);
    siem("WARN", "LOGIN_FAILED", ip, rid, { email });

    // ONE message for "no such account" and "wrong password". Distinguishing
    // them hands an attacker a free list of valid email addresses.
    return res.status(401).json({ error: "Email or password is incorrect." });
  }

  // Opportunistic upgrade. A successful login is the ONLY moment the
  // plaintext password exists, so it is the only chance to re-hash a row made
  // with weaker parameters. Users migrate as they arrive and nobody is told.
  if (needsRehash(analyst.secret_digest)) {
    try {
      const upgraded = await hashPassword(password);
      await query(
        "UPDATE analyst SET secret_digest = $2 WHERE analyst_id = $1",
        [analyst.analyst_id, upgraded],
      );
      siem("INFO", "PASSWORD_REHASHED", ip, rid, { email });
    } catch {
      // The login itself succeeded. Failing it because an optimisation failed
      // would be absurd.
    }
  }

  // ROTATION. Any session the caller arrived holding is destroyed rather than
  // upgraded, which is what closes session fixation (5.6).
  const previous = sessionTokenFrom(req);
  const { token, expiresAt } = await issueSession(
    Number(analyst.analyst_id),
    { ip, userAgent: req.headers["user-agent"] ?? null },
    previous,
  );

  await query("UPDATE analyst SET last_seen_at = now() WHERE analyst_id = $1", [
    analyst.analyst_id,
  ]);

  siem("INFO", "LOGIN_OK", ip, rid, { email, duty: analyst.duty });

  res.setHeader(
    "Set-Cookie",
    sessionCookie(token, expiresAt, isSecureRequest(req)),
  );

  // The token is NOT in the body. It is in an HttpOnly cookie, and putting it
  // in the body as well would hand it straight back to the JavaScript that
  // HttpOnly exists to keep it away from.
  res.json({
    email: analyst.email_address,
    duty: analyst.duty,
    expiresAt: expiresAt.toISOString(),
  });
}

// ---------------------------------------------------------------------------
//  7.9.2  POST /api/auth/logout
// ---------------------------------------------------------------------------
export async function logoutRoute(req: Request, res: Response) {
  const token = sessionTokenFrom(req);

  // Revoked SERVER-SIDE. Clearing the browser's copy alone would leave a
  // stolen token working, and would make "log out everywhere" a lie.
  if (token && hasDatabase()) {
    if (req.body?.everywhere === true) {
      const identity = await resolveSession(token);
      if (identity) {
        const n = await revokeAllSessions(identity.analystId);
        siem("INFO", "LOGOUT_ALL", getIP(req), getRid(req), {
          email: identity.email,
          sessions: n,
        });
      }
    } else {
      await revokeSession(token);
    }
  }

  res.setHeader("Set-Cookie", clearSessionCookie(isSecureRequest(req)));

  // 200 even when there was no session. Logging out is idempotent, and an
  // error here would only ever confuse someone who is already leaving.
  res.json({ ok: true });
}

// ---------------------------------------------------------------------------
//  7.9.3  GET /api/auth/me
// ---------------------------------------------------------------------------
export async function meRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.status(503).json({ error: "Authentication requires a database." });
  }

  const token = sessionTokenFrom(req);
  const identity = token ? await resolveSession(token) : null;

  if (!identity) {
    return res.status(401).json({ error: "Not signed in." });
  }

  res.json({ email: identity.email, duty: identity.duty });
}
