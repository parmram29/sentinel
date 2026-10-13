/**
 * Tenant GitHub sign-in (tenant-auth.ts) - the OAuth login/callback pair
 * that creates a tenant identity with no Sentinel session needed first.
 *
 * WHY A REAL HTTP SERVER FOR BOTH GITHUB HOSTS
 *   Same reasoning as app-auth.test.ts and webhook.test.ts: the real
 *   behaviour under test is what this code does with a real HTTP response
 *   shape (a real redirect Location, a real Set-Cookie, a real JSON body
 *   from the token exchange), which a stubbed fetch cannot show. One mock
 *   server plays both github.com (GITHUB_WEB_URL) and api.github.com
 *   (GITHUB_API_URL) - their paths never collide, and a route this small
 *   does not need two separate processes to prove the real one.
 *
 * WHY getSetCookie(), NOT headers.get("set-cookie")
 *   Every other cookie test in this codebase (auth.integration.test.ts)
 *   sets exactly one cookie per response, so .get("set-cookie") is enough
 *   there. The callback route here sets TWO on its success path (clear
 *   the one-time state cookie, then issue the session cookie) - .get()
 *   is not guaranteed to separate multiple Set-Cookie headers correctly,
 *   getSetCookie() is Node's own API for exactly this case.
 *
 * WHAT NEEDS A DATABASE AND WHAT DOES NOT
 *   The state-mismatch and missing-code paths return before touching the
 *   database at all - real regressions there would be caught without
 *   DATABASE_URL. Only the success path and the pending-deletion path
 *   reach upsertTenant/issueTenantSession, so only those are gated.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  tenantGithubLoginRoute,
  tenantGithubCallbackRoute,
  tenantMeRoute,
  tenantLogoutRoute,
} from "../07-routes/tenant-auth.js";
import { issueTenantSession, tenantSessionCookie } from "../05-auth/tenant-session.js";
import { hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

function cookiesFrom(res: Response): string[] {
  return (res.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie?.() ?? [];
}

function cookieNamed(res: Response, name: string): string | null {
  const found = cookiesFrom(res).find((c) => c.startsWith(`${name}=`));
  return found ? found.split(";")[0] : null;
}

let app: ReturnType<typeof express>;
let server: Server;
let base: string;

let mock: Server;
let mockBase: string;
let tokenExchangeRequests: Array<{ code: string; client_id: string; client_secret: string }>;
let nextTokenResponse: { access_token?: string; error?: string };
let nextUser: { id: number; login: string };

beforeAll(async () => {
  app = express();
  app.get("/api/tenant/github/login", tenantGithubLoginRoute);
  app.get("/api/tenant/github/callback", tenantGithubCallbackRoute);
  app.get("/api/tenant/me", tenantMeRoute);
  app.post("/api/tenant/logout", tenantLogoutRoute);
  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const gh = express();
  gh.use(express.json());
  gh.post("/login/oauth/access_token", (req, res) => {
    tokenExchangeRequests.push(req.body);
    if (nextTokenResponse.error) return res.status(200).json(nextTokenResponse);
    res.json(nextTokenResponse);
  });
  gh.get("/user", (req, res) => {
    const auth = req.headers.authorization;
    if (auth !== `Bearer ${nextTokenResponse.access_token}`) {
      return res.status(401).json({ message: "Bad credentials" });
    }
    res.json(nextUser);
  });
  mock = gh.listen(0, "127.0.0.1");
  await new Promise((r) => mock.once("listening", r));
  mockBase = `http://127.0.0.1:${(mock.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  await new Promise<void>((r) => mock.close(() => r()));
});

beforeEach(() => {
  process.env.GITHUB_APP_CLIENT_ID = "test-client-id";
  process.env.GITHUB_APP_CLIENT_SECRET = "test-client-secret";
  process.env.GITHUB_WEB_URL = mockBase;
  process.env.GITHUB_API_URL = mockBase;
  tokenExchangeRequests = [];
  nextTokenResponse = { access_token: "mock-access-token" };
  nextUser = { id: 424242, login: "octocat" };
});

afterEach(() => {
  delete process.env.GITHUB_APP_CLIENT_ID;
  delete process.env.GITHUB_APP_CLIENT_SECRET;
  delete process.env.GITHUB_WEB_URL;
  delete process.env.GITHUB_API_URL;
});

describe("tenant GitHub login - starting the OAuth round trip", () => {
  it("is unavailable with no client id/secret configured", async () => {
    delete process.env.GITHUB_APP_CLIENT_ID;
    const res = await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" });
    expect(res.status).toBe(503);
  });

  it("redirects to GitHub's authorize endpoint with a state and no redirect_uri", async () => {
    const res = await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" });
    expect(res.status).toBe(302);

    const location = new URL(res.headers.get("location")!);
    expect(`${location.protocol}//${location.host}`).toBe(mockBase);
    expect(location.pathname).toBe("/login/oauth/authorize");
    expect(location.searchParams.get("client_id")).toBe("test-client-id");
    expect(location.searchParams.get("state")).toMatch(/^[\w-]{16,}$/);
    expect(location.searchParams.has("redirect_uri")).toBe(false);
  });

  it("sets the state cookie Lax, not Strict - it must survive GitHub's own redirect back", async () => {
    const res = await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" });
    const cookie = cookieNamed(res, "sentinel_tenant_oauth_state");
    expect(cookie).toBeTruthy();
    const full = cookiesFrom(res).find((c) => c.startsWith("sentinel_tenant_oauth_state="))!;
    expect(full).toContain("SameSite=Lax");
    expect(full).toContain("HttpOnly");
  });

  it("gives two separate calls two different state values", async () => {
    const a = cookieNamed(
      await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" }),
      "sentinel_tenant_oauth_state",
    );
    const b = cookieNamed(
      await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" }),
      "sentinel_tenant_oauth_state",
    );
    expect(a).not.toBe(b);
  });
});

describe("tenant GitHub callback - the parts that never touch the database", () => {
  it("rejects a callback with no state cookie at all", async () => {
    const res = await fetch(
      `${base}/api/tenant/github/callback?code=irrelevant&state=anything`,
      { redirect: "manual" },
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/account?tenant_auth=state_mismatch");
  });

  it("rejects a callback whose state does not match the cookie - the CSRF case", async () => {
    const login = await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" });
    const stateCookie = cookieNamed(login, "sentinel_tenant_oauth_state")!;

    const res = await fetch(
      `${base}/api/tenant/github/callback?code=irrelevant&state=something-else-entirely`,
      { redirect: "manual", headers: { cookie: stateCookie } },
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/account?tenant_auth=state_mismatch");
    // Never reached the token exchange - a forged state must not even get
    // that far.
    expect(tokenExchangeRequests).toHaveLength(0);
  });

  it("clears the state cookie on a mismatch, so it cannot be replayed", async () => {
    const res = await fetch(
      `${base}/api/tenant/github/callback?code=x&state=y`,
      { redirect: "manual" },
    );
    const cleared = cookiesFrom(res).find((c) => c.startsWith("sentinel_tenant_oauth_state="));
    expect(cleared).toContain("Max-Age=0");
  });

  it("rejects a callback with a valid state but no code", async () => {
    const login = await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" });
    const stateCookie = cookieNamed(login, "sentinel_tenant_oauth_state")!;
    const state = new URL(login.headers.get("location")!).searchParams.get("state");

    const res = await fetch(`${base}/api/tenant/github/callback?state=${state}`, {
      redirect: "manual",
      headers: { cookie: stateCookie },
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/account?tenant_auth=missing_code");
  });
});

describeDb("tenant GitHub callback - the real sign-in, needs a database", () => {
  async function validCallback() {
    const login = await fetch(`${base}/api/tenant/github/login`, { redirect: "manual" });
    const stateCookie = cookieNamed(login, "sentinel_tenant_oauth_state")!;
    const state = new URL(login.headers.get("location")!).searchParams.get("state");
    return fetch(`${base}/api/tenant/github/callback?code=real-code&state=${state}`, {
      redirect: "manual",
      headers: { cookie: stateCookie },
    });
  }

  beforeEach(async () => {
    await query("TRUNCATE tenant_access_grant, tenant RESTART IDENTITY CASCADE");
  });

  it("exchanges the code, reads the user, and issues a tenant session", async () => {
    const res = await validCallback();

    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/account?tenant_auth=signed_in&login=octocat");
    expect(tokenExchangeRequests).toHaveLength(1);
    expect(tokenExchangeRequests[0].code).toBe("real-code");
    expect(tokenExchangeRequests[0].client_id).toBe("test-client-id");

    const sessionCookie = cookiesFrom(res).find((c) =>
      c.startsWith("sentinel_tenant_session="),
    );
    expect(sessionCookie).toBeTruthy();
    expect(sessionCookie).toContain("HttpOnly");
    expect(sessionCookie).toContain("SameSite=Strict");

    const rows = await query<{ github_user_id: string; github_login: string }>(
      "SELECT github_user_id, github_login FROM tenant WHERE github_login = 'octocat'",
    );
    expect(rows).toHaveLength(1);
    expect(Number(rows[0].github_user_id)).toBe(424242);
  });

  it("re-signing in the same GitHub account updates the row rather than duplicating it", async () => {
    await validCallback();
    await validCallback();

    const rows = await query<{ n: string }>(
      "SELECT count(*) AS n FROM tenant WHERE github_user_id = 424242",
    );
    expect(Number(rows[0].n)).toBe(1);
  });

  it("turns back a sign-in for a tenant pending deletion, without reactivating them", async () => {
    await query(
      `INSERT INTO tenant (github_user_id, github_login, deleted_at)
       VALUES (424242, 'octocat', now())`,
    );

    const res = await validCallback();
    expect(res.headers.get("location")).toBe("/account?tenant_auth=pending_deletion");

    const sessionCookie = cookiesFrom(res).find((c) =>
      c.startsWith("sentinel_tenant_session="),
    );
    expect(sessionCookie).toBeUndefined();

    const rows = await query<{ deleted_at: string | null }>(
      "SELECT deleted_at FROM tenant WHERE github_user_id = 424242",
    );
    expect(rows[0].deleted_at).not.toBeNull();
  });

  it("reports GitHub's own token-exchange error rather than a generic failure", async () => {
    nextTokenResponse = { error: "bad_verification_code" };
    const res = await validCallback();
    expect(res.headers.get("location")).toBe("/account?tenant_auth=error");
  });
});

describeDb("tenant me/logout - needs a database", () => {
  // tenantMeRoute checks hasDatabase() before it even looks for a cookie
  // (same guard order as auth.ts's meRoute) - so "no cookie" only reaches
  // the real 401 branch with a database configured, which is why this
  // case lives here rather than in the no-database group above.
  beforeEach(async () => {
    await query("TRUNCATE tenant_access_grant, tenant RESTART IDENTITY CASCADE");
  });

  async function makeTenantCookie(githubUserId: number): Promise<string> {
    const rows = await query<{ tenant_id: string }>(
      `INSERT INTO tenant (github_user_id, github_login) VALUES ($1, $2)
       RETURNING tenant_id`,
      [githubUserId, `tenant-${githubUserId}`],
    );
    const { token, expiresAt } = await issueTenantSession(Number(rows[0].tenant_id));
    return tenantSessionCookie(token, expiresAt, false).split(";")[0];
  }

  it("401s with no tenant session cookie at all", async () => {
    const res = await fetch(`${base}/api/tenant/me`);
    expect(res.status).toBe(401);
  });

  it("reports the signed-in tenant's identity", async () => {
    const cookie = await makeTenantCookie(9001);
    const res = await fetch(`${base}/api/tenant/me`, { headers: { cookie } });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ tenantId: 1, githubLogin: "tenant-9001" });
  });

  it("signs out: the same cookie no longer resolves afterward", async () => {
    const cookie = await makeTenantCookie(9002);

    const before = await fetch(`${base}/api/tenant/me`, { headers: { cookie } });
    expect(before.status).toBe(200);

    const logout = await fetch(`${base}/api/tenant/logout`, { method: "POST", headers: { cookie } });
    expect(logout.status).toBe(200);
    expect(cookiesFrom(logout).find((c) => c.startsWith("sentinel_tenant_session="))).toContain(
      "Max-Age=0",
    );

    const after = await fetch(`${base}/api/tenant/me`, { headers: { cookie } });
    expect(after.status).toBe(401);
  });
});
