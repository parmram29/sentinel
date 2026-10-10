
/**
 * ===========================================================================
 *  TENANT SESSION - a signed-in GitHub identity, kept apart from staff
 * ===========================================================================
 *
 *  WHY THIS MIRRORS session.ts INSTEAD OF EXTENDING IT
 *    Same reasoning as tenant_access_grant (280) mirroring access_grant
 *    (060): a tenant session and an operator session must never be
 *    resolvable by the same code path, or a bug that reuses the wrong
 *    resolver grants the wrong privilege silently. A separate cookie name
 *    means the two can coexist in one browser, too - an operator who also
 *    tries the public demo as a visitor should not have one sign-in
 *    silently clear the other.
 *
 *  WHY NO Authorization: Bearer FALLBACK HERE
 *    session.ts's sessionTokenFrom() also accepts a Bearer header, for CLI
 *    and API clients that authenticate as an operator outside a browser.
 *    Nothing in this plan has a tenant acting outside a browser - sign-in
 *    is a GitHub OAuth redirect, which only ever produces a cookie. Adding
 *    the fallback here would be a code path with no caller.
 *
 *  EDIT THIS FILE WHEN
 *    - a tenant-facing CLI or API client needs to authenticate outside a
 *      browser (add the Bearer fallback back, mirroring session.ts, only
 *      once that caller exists).
 */
import { createHash, randomBytes } from "node:crypto";
import type { Request } from "express";
import { query } from "../02-data/pool.js";

const TOKEN_BYTES = 32;


export const TENANT_SESSION_TTL_MS = 8 * 60 * 60 * 1000;

export interface TenantSessionIdentity {
  tenantId: number;
  grantId: number;
  githubLogin: string;
}

function digest(raw: string): Buffer {
  return createHash("sha256").update(raw, "utf8").digest();
}


export async function issueTenantSession(
  tenantId: number,
  meta: { ip?: string | null; userAgent?: string | null } = {},
): Promise<{ token: string; expiresAt: Date }> {
  const token = randomBytes(TOKEN_BYTES).toString("base64url");
  const expiresAt = new Date(Date.now() + TENANT_SESSION_TTL_MS);

  await query(
    `INSERT INTO tenant_access_grant
       (token_digest, tenant_id, expires_at, issued_to, issued_for)
     VALUES ($1, $2, $3, $4, $5)`,
    [
      digest(token),
      tenantId,
      expiresAt,
      meta.ip && meta.ip !== "unknown" ? meta.ip : null,
      meta.userAgent?.slice(0, 500) ?? null,
    ],
  );

  return { token, expiresAt };
}


export async function resolveTenantSession(
  token: string,
): Promise<TenantSessionIdentity | null> {
  if (!token) return null;

  const rows = await query<{
    tenant_access_grant_id: string;
    tenant_id: string;
    github_login: string;
  }>(
    `SELECT g.tenant_access_grant_id, g.tenant_id, t.github_login
       FROM tenant_access_grant AS g
       JOIN tenant              AS t ON t.tenant_id = g.tenant_id
      WHERE g.token_digest = $1
        AND g.revoked_at IS NULL
        AND g.expires_at > now()
        AND t.deleted_at IS NULL`,
    [digest(token)],
  );

  if (rows.length === 0) return null;

  return {
    tenantId: Number(rows[0].tenant_id),
    grantId: Number(rows[0].tenant_access_grant_id),
    githubLogin: rows[0].github_login,
  };
}


export async function revokeTenantSession(token: string): Promise<boolean> {
  const rows = await query<{ tenant_access_grant_id: string }>(
    `UPDATE tenant_access_grant
        SET revoked_at = now()
      WHERE token_digest = $1
        AND revoked_at IS NULL
    RETURNING tenant_access_grant_id`,
    [digest(token)],
  );
  return rows.length > 0;
}


export async function revokeAllTenantSessions(tenantId: number): Promise<number> {
  const rows = await query<{ tenant_access_grant_id: string }>(
    `UPDATE tenant_access_grant
        SET revoked_at = now()
      WHERE tenant_id = $1
        AND revoked_at IS NULL
    RETURNING tenant_access_grant_id`,
    [tenantId],
  );
  return rows.length;
}


export async function sweepTenantSessions(olderThanDays = 30): Promise<number> {
  const rows = await query<{ tenant_access_grant_id: string }>(
    `DELETE FROM tenant_access_grant
      WHERE expires_at < now() - ($1 || ' days')::interval
    RETURNING tenant_access_grant_id`,
    [String(olderThanDays)],
  );
  return rows.length;
}




export const TENANT_SESSION_COOKIE = "sentinel_tenant_session";


export function tenantSessionTokenFrom(req: Request): string | null {
  const cookie = req.headers.cookie;
  if (!cookie) return null;

  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === TENANT_SESSION_COOKIE && rest.length > 0) {
      return decodeURIComponent(rest.join("="));
    }
  }
  return null;
}


export function tenantSessionCookie(
  token: string,
  expiresAt: Date,
  secure: boolean,
): string {
  const maxAge = Math.max(0, Math.floor((expiresAt.getTime() - Date.now()) / 1000));
  return [
    `${TENANT_SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${maxAge}`,
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}


export function clearTenantSessionCookie(secure: boolean): string {
  return [
    `${TENANT_SESSION_COOKIE}=`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    "Max-Age=0",
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}
