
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


let DUMMY_HASH: string | null = null;
async function dummyHash(): Promise<string> {
  DUMMY_HASH ??= await hashPassword("a password that is not anybody's, ever");
  return DUMMY_HASH;
}

function isSecureRequest(req: Request): boolean {
  return req.secure || req.protocol === "https";
}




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

  
  
  const ok = await verifyPassword(
    analyst?.secret_digest ?? (await dummyHash()),
    password,
  );

  if (!analyst || !ok) {
    strike(ip, "Failed login", rid);
    siem("WARN", "LOGIN_FAILED", ip, rid, { email });

    
    
    return res.status(401).json({ error: "Email or password is incorrect." });
  }

  
  
  
  if (needsRehash(analyst.secret_digest)) {
    try {
      const upgraded = await hashPassword(password);
      await query(
        "UPDATE analyst SET secret_digest = $2 WHERE analyst_id = $1",
        [analyst.analyst_id, upgraded],
      );
      siem("INFO", "PASSWORD_REHASHED", ip, rid, { email });
    } catch {
      
      
    }
  }

  
  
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

  
  
  
  res.json({
    email: analyst.email_address,
    duty: analyst.duty,
    expiresAt: expiresAt.toISOString(),
  });
}




export async function logoutRoute(req: Request, res: Response) {
  const token = sessionTokenFrom(req);

  
  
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

  
  
  res.json({ ok: true });
}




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
