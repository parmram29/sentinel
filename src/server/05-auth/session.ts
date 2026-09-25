
import { createHash, randomBytes } from "node:crypto";
import type { Request } from "express";
import { query } from "../02-data/pool.js";

const TOKEN_BYTES = 32;


export const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

export interface SessionIdentity {
  analystId: number;
  grantId: number;
  email: string;
  duty: string;
}

function digest(raw: string): Buffer {
  return createHash("sha256").update(raw, "utf8").digest();
}


export async function issueSession(
  analystId: number,
  meta: { ip?: string | null; userAgent?: string | null } = {},
  previousToken?: string | null,
): Promise<{ token: string; expiresAt: Date }> {
  if (previousToken) await revokeSession(previousToken);

  const token = randomBytes(TOKEN_BYTES).toString("base64url");
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

  await query(
    `INSERT INTO access_grant
       (token_digest, analyst_id, expires_at, issued_to, issued_for)
     VALUES ($1, $2, $3, $4, $5)`,
    [
      digest(token),
      analystId,
      expiresAt,
      meta.ip && meta.ip !== "unknown" ? meta.ip : null,
      meta.userAgent?.slice(0, 500) ?? null,
    ],
  );

  return { token, expiresAt };
}


export async function resolveSession(
  token: string,
): Promise<SessionIdentity | null> {
  if (!token) return null;

  const rows = await query<{
    access_grant_id: string;
    analyst_id: string;
    email_address: string;
    duty: string;
  }>(
    `SELECT g.access_grant_id, g.analyst_id, a.email_address, a.duty
       FROM access_grant AS g
       JOIN analyst      AS a ON a.analyst_id = g.analyst_id
      WHERE g.token_digest = $1
        AND g.revoked_at IS NULL
        AND g.expires_at > now()`,
    [digest(token)],
  );

  if (rows.length === 0) return null;

  return {
    analystId: Number(rows[0].analyst_id),
    grantId: Number(rows[0].access_grant_id),
    email: rows[0].email_address,
    duty: rows[0].duty,
  };
}


export async function revokeSession(token: string): Promise<boolean> {
  const rows = await query<{ access_grant_id: string }>(
    `UPDATE access_grant
        SET revoked_at = now()
      WHERE token_digest = $1
        AND revoked_at IS NULL
    RETURNING access_grant_id`,
    [digest(token)],
  );
  return rows.length > 0;
}


export async function revokeAllSessions(analystId: number): Promise<number> {
  const rows = await query<{ access_grant_id: string }>(
    `UPDATE access_grant
        SET revoked_at = now()
      WHERE analyst_id = $1
        AND revoked_at IS NULL
    RETURNING access_grant_id`,
    [analystId],
  );
  return rows.length;
}


export async function sweepSessions(olderThanDays = 30): Promise<number> {
  const rows = await query<{ access_grant_id: string }>(
    `DELETE FROM access_grant
      WHERE expires_at < now() - ($1 || ' days')::interval
    RETURNING access_grant_id`,
    [String(olderThanDays)],
  );
  return rows.length;
}





export const SESSION_COOKIE = "sentinel_session";


export function sessionTokenFrom(req: Request): string | null {
  const cookie = req.headers.cookie;
  if (cookie) {
    for (const part of cookie.split(";")) {
      const [name, ...rest] = part.trim().split("=");
      if (name === SESSION_COOKIE && rest.length > 0) {
        return decodeURIComponent(rest.join("="));
      }
    }
  }

  const header = req.headers.authorization;
  if (header?.startsWith("Bearer ")) {
    const value = header.slice(7).trim();
    if (value && !value.startsWith("snt_")) return value;
  }

  return null;
}


export function sessionCookie(
  token: string,
  expiresAt: Date,
  secure: boolean,
): string {
  const maxAge = Math.max(0, Math.floor((expiresAt.getTime() - Date.now()) / 1000));
  return [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${maxAge}`,
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}


export function clearSessionCookie(secure: boolean): string {
  return [
    `${SESSION_COOKIE}=`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    "Max-Age=0",
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}
