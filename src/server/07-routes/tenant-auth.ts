
/**
 * ===========================================================================
 *  TENANT GITHUB SIGN-IN (7.x) - "Sign in with GitHub" for an audited visitor
 * ===========================================================================
 *
 *  HOW THIS DIFFERS FROM github-setup.ts, EVEN THOUGH BOTH TALK TO GITHUB
 *    github-setup.ts links an OPERATOR's existing Sentinel session to a
 *    GitHub App INSTALLATION - it already knows who the operator is (their
 *    session cookie) and is only learning which repos they connected. This
 *    file is how someone becomes a Sentinel identity in the first place,
 *    with no Sentinel session yet - GitHub OAuth, not an App installation.
 *    Same GitHub App registration (GITHUB_APP_CLIENT_ID/SECRET live beside
 *    GITHUB_APP_ID/PRIVATE_KEY in .env.example), two different flows.
 *
 *  WHY THE STATE COOKIE IS SameSite=Lax, NOT Strict
 *    Every other cookie in this app (session.ts, tenant-session.ts) is
 *    SameSite=Strict, and that is deliberately not copied here. The
 *    callback request arrives as a top-level navigation FROM github.com -
 *    a cross-site redirect, by definition. A Strict cookie is withheld on
 *    exactly that kind of request, so the callback would never see its own
 *    state cookie and every sign-in would fail the CSRF check it is trying
 *    to pass. Lax still blocks what matters here (no cookie is sent on a
 *    cross-site POST, fetch, or image load), which is what a 10-minute,
 *    single-use nonce needs.
 *
 *  WHY redirect_uri IS NEVER PASSED
 *    The App's Callback URL, configured once on its GitHub settings page
 *    (the same page the Setup URL and webhook URL already live on), is
 *    what GitHub uses when the request omits redirect_uri. Computing it
 *    instead from req.protocol/req.get("host") would depend on this
 *    process trusting its own proxy headers correctly - one more thing to
 *    get right for a value that is static in practice and already has a
 *    place to live.
 *
 *  WHY A SIGNED-IN TENANT PENDING DELETION IS TURNED BACK, NOT REACTIVATED
 *    upsertTenant() never clears deleted_at - only an operator's deliberate
 *    archival step (a later phase) does. If signing in again silently
 *    undid a deletion request, deleted_at would not be the tombstone
 *    02-data layer's resolveTenantSession() already treats it as.
 *
 *  WHY EVERY REDIRECT LANDS ON /account, NOT /
 *    7.7 gave the client a dedicated account screen that already reads
 *    this same tenant_auth query flag for its own error banner - landing
 *    anywhere else would mean a second place has to know this convention.
 *    Same "redirect with a query flag" shape github-setup.ts already
 *    uses, just a different landing path now that one exists.
 */
import { randomBytes } from "node:crypto";
import type { Request, Response } from "express";
import { envStr } from "../01-config/env.js";
import { hasDatabase, query } from "../02-data/pool.js";
import {
  clearTenantSessionCookie,
  issueTenantSession,
  resolveTenantSession,
  revokeTenantSession,
  tenantSessionCookie,
  tenantSessionTokenFrom,
} from "../05-auth/tenant-session.js";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";

const STATE_COOKIE = "sentinel_tenant_oauth_state";
const STATE_TTL_MS = 10 * 60 * 1000;

// Overridable the same way app-auth.ts's and client.ts's own API() are, so
// a test can point both GitHub hosts this file talks to - the plain web
// host for OAuth, the REST API for reading the signed-in user - at a real
// local server instead of either hitting the network or mocking fetch.
const GITHUB_WEB = () => envStr("GITHUB_WEB_URL", "https://github.com");
const GITHUB_API = () => envStr("GITHUB_API_URL", "https://api.github.com");

export function hasGithubOAuth(): boolean {
  return Boolean(process.env.GITHUB_APP_CLIENT_ID && process.env.GITHUB_APP_CLIENT_SECRET);
}

function clientId(): string {
  const id = process.env.GITHUB_APP_CLIENT_ID?.trim();
  if (!id) throw new Error("GITHUB_APP_CLIENT_ID not configured.");
  return id;
}

function clientSecret(): string {
  const secret = process.env.GITHUB_APP_CLIENT_SECRET?.trim();
  if (!secret) throw new Error("GITHUB_APP_CLIENT_SECRET not configured.");
  return secret;
}

function isSecureRequest(req: Request): boolean {
  return req.secure || req.protocol === "https";
}

function stateCookie(state: string, secure: boolean): string {
  return [
    `${STATE_COOKIE}=${encodeURIComponent(state)}`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    `Max-Age=${Math.floor(STATE_TTL_MS / 1000)}`,
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}

function clearStateCookie(secure: boolean): string {
  return [
    `${STATE_COOKIE}=`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    "Max-Age=0",
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}

function stateFromCookie(req: Request): string | null {
  const cookie = req.headers.cookie;
  if (!cookie) return null;
  for (const part of cookie.split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === STATE_COOKIE && rest.length > 0) {
      return decodeURIComponent(rest.join("="));
    }
  }
  return null;
}


export async function tenantGithubLoginRoute(req: Request, res: Response) {
  if (!hasGithubOAuth()) {
    return res.status(503).json({
      error: "GitHub sign-in is not configured on this server.",
    });
  }

  const state = randomBytes(16).toString("base64url");
  const secure = isSecureRequest(req);

  res.append("Set-Cookie", stateCookie(state, secure));

  const url = new URL("/login/oauth/authorize", GITHUB_WEB());
  url.searchParams.set("client_id", clientId());
  url.searchParams.set("state", state);
  res.redirect(url.toString());
}


interface GithubUser {
  id: number;
  login: string;
}

async function exchangeCodeForToken(code: string): Promise<string> {
  const res = await fetch(new URL("/login/oauth/access_token", GITHUB_WEB()), {
    method: "POST",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      "user-agent": "Sentinel",
    },
    body: JSON.stringify({
      client_id: clientId(),
      client_secret: clientSecret(),
      code,
    }),
  });

  if (!res.ok) {
    throw new Error(`GitHub refused the code exchange: ${res.status}`);
  }

  const body = (await res.json()) as {
    access_token?: string;
    error?: string;
    error_description?: string;
  };

  if (!body.access_token) {
    throw new Error(body.error_description ?? body.error ?? "No access token returned.");
  }

  return body.access_token;
}

async function githubUser(accessToken: string): Promise<GithubUser> {
  const res = await fetch(new URL("/user", GITHUB_API()), {
    headers: {
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      authorization: `Bearer ${accessToken}`,
      "user-agent": "Sentinel",
    },
  });

  if (!res.ok) {
    throw new Error(`Could not read the signed-in GitHub user: ${res.status}`);
  }

  return (await res.json()) as GithubUser;
}

async function upsertTenant(
  githubUserId: number,
  githubLogin: string,
): Promise<{ tenantId: number; deletedAt: string | null }> {
  const rows = await query<{ tenant_id: string; deleted_at: string | null }>(
    `INSERT INTO tenant (github_user_id, github_login)
     VALUES ($1, $2)
     ON CONFLICT (github_user_id) DO UPDATE
        SET github_login = EXCLUDED.github_login
          , last_seen_at = now()
     RETURNING tenant_id, deleted_at`,
    [githubUserId, githubLogin],
  );
  return { tenantId: Number(rows[0].tenant_id), deletedAt: rows[0].deleted_at };
}


export async function tenantGithubCallbackRoute(req: Request, res: Response) {
  const ip = getIP(req);
  const rid = getRid(req);
  const secure = isSecureRequest(req);

  // One-time use regardless of outcome: a replayed callback must not
  // succeed just because the first attempt's cookie was still sitting in
  // the browser. res.append, not setHeader - this response may also need
  // to set the tenant session cookie below, and setHeader on the same
  // header name twice would silently discard this one.
  res.append("Set-Cookie", clearStateCookie(secure));

  const expectedState = stateFromCookie(req);
  const receivedState = typeof req.query.state === "string" ? req.query.state : null;

  if (!expectedState || !receivedState || expectedState !== receivedState) {
    siem("WARN", "TENANT_OAUTH_STATE_MISMATCH", ip, rid, {});
    return res.redirect("/account?tenant_auth=state_mismatch");
  }

  const code = typeof req.query.code === "string" ? req.query.code : null;
  if (!code) {
    return res.redirect("/account?tenant_auth=missing_code");
  }

  try {
    const accessToken = await exchangeCodeForToken(code);
    const user = await githubUser(accessToken);
    const { tenantId, deletedAt } = await upsertTenant(user.id, user.login);

    if (deletedAt) {
      siem("WARN", "TENANT_SIGNIN_PENDING_DELETION", ip, rid, { githubLogin: user.login });
      return res.redirect("/account?tenant_auth=pending_deletion");
    }

    const { token, expiresAt } = await issueTenantSession(tenantId, {
      ip,
      userAgent: req.headers["user-agent"],
    });

    res.append("Set-Cookie", tenantSessionCookie(token, expiresAt, secure));

    siem("INFO", "TENANT_SIGNED_IN", ip, rid, { githubLogin: user.login });
    res.redirect(`/account?tenant_auth=signed_in&login=${encodeURIComponent(user.login)}`);
  } catch (err) {
    siem("HIGH", "TENANT_OAUTH_FAILED", ip, rid, {
      error: err instanceof Error ? err.message : String(err),
    });
    res.redirect("/account?tenant_auth=error");
  }
}

// Mirrors auth.ts's meRoute exactly, reading the cookie/table pair this
// file owns instead - the client UI (7.x) needs this to tell "nobody
// signed in" apart from "signed in as this GitHub login" without being
// able to read the HttpOnly session cookie itself.
export async function tenantMeRoute(req: Request, res: Response) {
  if (!hasDatabase()) {
    return res.status(503).json({ error: "Tenant sign-in requires a database." });
  }

  const token = tenantSessionTokenFrom(req);
  const identity = token ? await resolveTenantSession(token) : null;

  if (!identity) {
    return res.status(401).json({ error: "Not signed in." });
  }

  res.json({ tenantId: identity.tenantId, githubLogin: identity.githubLogin });
}

// Mirrors auth.ts's logoutRoute. No "everywhere" option like the operator
// one - a tenant session has exactly one cookie per browser and no CLI/API
// caller (tenant-session.ts's own header comment), so there is nothing a
// second session could be that this one call would miss.
export async function tenantLogoutRoute(req: Request, res: Response) {
  const token = tenantSessionTokenFrom(req);
  if (token && hasDatabase()) {
    await revokeTenantSession(token);
  }

  res.setHeader("Set-Cookie", clearTenantSessionCookie(isSecureRequest(req)));
  res.json({ ok: true });
}
