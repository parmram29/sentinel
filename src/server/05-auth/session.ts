/**
 * ===========================================================================
 *  5.6  SESSIONS - proving who you are, once, then carrying a wristband
 * ===========================================================================
 *
 *  THE IDEA
 *    A theme park checks your identity at the gate and gives you a wristband.
 *    Every ride checks the band. You do not re-prove who you are at each one.
 *
 *    The session token is the wristband: 32 random bytes, issued after a
 *    successful login, presented on every subsequent request.
 *
 *  ROTATION, AND THE ATTACK IT CLOSES
 *    An attacker hands you a wristband before you reach the gate. "Here, use
 *    mine." You go to the gate, prove who you are, and the park upgrades THAT
 *    BAND to VIP. The attacker still has the number written down, and now it
 *    opens doors it did not before.
 *
 *    That is SESSION FIXATION, and the fix is one rule:
 *
 *        WHEN PRIVILEGES CHANGE, THROW THE TOKEN AWAY AND ISSUE A NEW ONE.
 *
 *    So logging in never reuses a session. It creates one, and revokes
 *    whatever the caller was holding.
 *
 *  REVOCATION IS SERVER-SIDE, AND THAT IS THE POINT
 *    Signing out sets revoked_at on the row. It does not merely delete the
 *    browser's copy - a stolen token would still work if it did, and "log out
 *    of all devices" would be a lie.
 *
 *  WHY THE STORED VALUE IS A DIGEST
 *    Same reasoning as service tokens (5.3), and it matters as much. If this
 *    table held live tokens and the database leaked, an attacker would not
 *    need to crack a single password - they would paste the tokens into a
 *    browser and be signed in as every user immediately.
 *
 *    SHA-256, not argon2: a 32-byte random token is unguessable, so slowness
 *    would buy nothing and would tax every authenticated request.
 *
 *  EDIT THIS FILE WHEN
 *    - session lifetime changes
 *    - a new event should force rotation
 */
import { createHash, randomBytes } from "node:crypto";
import type { Request } from "express";
import { query } from "../02-data/pool.js";

const TOKEN_BYTES = 32;

/**
 * Eight hours. Long enough for a working day, short enough that a token
 * lifted from a shared machine is not useful tomorrow.
 *
 * There is no "remember me" and no sliding renewal, deliberately: both extend
 * the window in which a stolen token works, and neither is worth it for a
 * tool whose sessions are measured in hours of active use.
 */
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

/**
 * Issue a session, revoking any the caller already held.
 *
 * `previousToken` is what closes session fixation: if the caller arrived
 * carrying a session, it dies here rather than being upgraded.
 */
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

/**
 * Resolve a session token to the analyst holding it, or null.
 *
 * One join, so a request costs one round trip rather than two. Expiry and
 * revocation are evaluated BY THE DATABASE - `expires_at > now()` uses the
 * database's clock, so instances with skewed clocks cannot disagree about
 * whether a session is still alive.
 */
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

/** Sign out. Takes effect on the very next request, everywhere. */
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

/** Sign out everywhere. For a password change, or a suspected compromise. */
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

/**
 * Delete grants that expired long ago.
 *
 * Not immediately on expiry: a recently expired grant still answers "was this
 * session alive when that event was recorded", which a security tool should
 * be able to answer about itself. Thirty days is the compromise between that
 * and a table that grows for ever.
 */
export async function sweepSessions(olderThanDays = 30): Promise<number> {
  const rows = await query<{ access_grant_id: string }>(
    `DELETE FROM access_grant
      WHERE expires_at < now() - ($1 || ' days')::interval
    RETURNING access_grant_id`,
    [String(olderThanDays)],
  );
  return rows.length;
}

// ---------------------------------------------------------------------------
//  5.6.1  The cookie
// ---------------------------------------------------------------------------

export const SESSION_COOKIE = "sentinel_session";

/**
 * Read the session token from a request.
 *
 * Cookie first, Authorization header second. The cookie is how a browser
 * carries it; the header exists for curl and for tests, which have no cookie
 * jar. A service token (snt_) is NOT a session and is skipped here - 5.4
 * handles those, and treating one as a failed session would earn the caller
 * a strike for using a perfectly valid credential.
 */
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

/**
 * The Set-Cookie value for a session, with every flag that matters.
 *
 *   HttpOnly       JavaScript on the page CANNOT read this cookie. If an
 *                  attacker ever gets a script onto the page, the first thing
 *                  it does is steal the login token. In localStorage that is
 *                  a one-line theft; here the script literally cannot see it,
 *                  while the browser still sends it on every request.
 *
 *                  This is the concrete reason to move off a localStorage JWT.
 *
 *   SameSite=Strict  The browser sends this cookie ONLY on requests that
 *                  started from this site. An attacker's page containing a
 *                  hidden form that posts to /api/execute would otherwise
 *                  have your cookie attached automatically, and the request
 *                  would look entirely legitimate. That is CSRF, and this
 *                  flag closes it.
 *
 *                  Strict rather than Lax on purpose: Lax still sends the
 *                  cookie on top-level navigations, and this application has
 *                  no need to be linked into from elsewhere.
 *
 *   Secure         Only over HTTPS. Without it, anyone on the same coffee
 *                  shop wifi reads the wristband off the wire.
 *
 *                  Set only when the request actually arrived over HTTPS.
 *                  Sending Secure over plain http means the browser DISCARDS
 *                  the cookie and login silently fails on localhost - the
 *                  same class of self-inflicted wound as sending HSTS over
 *                  http, which cost this project an afternoon (4.5).
 *
 *   Path=/         One session for the whole application.
 *   Max-Age        So the browser drops it when the server would anyway.
 */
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

/** The Set-Cookie value that clears the session. */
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
