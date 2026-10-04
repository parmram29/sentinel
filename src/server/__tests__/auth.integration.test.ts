/**
 * Integration tests for authentication (server sections 5.5, 5.6, 7.9).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * These cover the three decisions that make this worth implementing rather
 * than importing: argon2id, session rotation, and cookies a script cannot
 * read.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { hashPassword, needsRehash, passwordProblems, verifyPassword } from "../05-auth/password.js";
import {
  SESSION_COOKIE,
  issueSession,
  resolveSession,
  revokeAllSessions,
  revokeSession,
} from "../05-auth/session.js";
import { loginRoute, logoutRoute, meRoute, signupRoute } from "../07-routes/auth.js";
import { attachRequestId } from "../04-http/request.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

const EMAIL = "auth-test@example.test";
const PASSWORD = "a-long-enough-passphrase";

let server: Server;
let base: string;
let analystId: number;

beforeAll(async () => {
  if (!live) return;

  const app = express();
  app.use(express.json());
  app.use(attachRequestId);
  app.post("/api/auth/login", loginRoute);
  app.post("/api/auth/signup", signupRoute);
  app.post("/api/auth/logout", logoutRoute);
  app.get("/api/auth/me", meRoute);

  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  if (!live) return;
  await new Promise<void>((r) => server.close(() => r()));
  await query("DELETE FROM analyst WHERE email_address LIKE '%@example.test'");
  await closeDatabase();
});

beforeEach(async () => {
  if (!live) return;
  await query("DELETE FROM analyst WHERE email_address LIKE '%@example.test'");
  const rows = await query<{ analyst_id: string }>(
    `INSERT INTO analyst (email_address, secret_digest, duty)
     VALUES ($1, $2, 'operator') RETURNING analyst_id`,
    [EMAIL, await hashPassword(PASSWORD)],
  );
  analystId = Number(rows[0].analyst_id);
});

function login(email = EMAIL, password = PASSWORD) {
  return fetch(`${base}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
}

function cookieFrom(res: Response): string {
  return (res.headers.get("set-cookie") ?? "").split(";")[0];
}

describe("5.5 password hashing", () => {
  it("never stores the password itself", async () => {
    const hash = await hashPassword("correct horse battery staple");
    expect(hash).not.toContain("correct horse");
    expect(hash.startsWith("$argon2id$")).toBe(true);
  });

  it("carries its own salt, so identical passwords hash differently", async () => {
    // Without a per-password salt, one precomputed table cracks every account
    // at once, and two users with the same password are visibly the same.
    const a = await hashPassword("the same password here");
    const b = await hashPassword("the same password here");
    expect(a).not.toBe(b);
    expect(await verifyPassword(a, "the same password here")).toBe(true);
    expect(await verifyPassword(b, "the same password here")).toBe(true);
  });

  it("records its parameters in the hash, so raising the cost is safe", async () => {
    const hash = await hashPassword(PASSWORD);
    // Note the order: argon2 emits m, then p, then t. The first version of
    // this assertion guessed m,t,p and failed against a perfectly good hash.
    expect(hash).toMatch(/\$m=\d+,p=\d+,t=\d+\$/);
    expect(needsRehash(hash)).toBe(false);
  });

  it("says a hash from weaker settings needs replacing", () => {
    const weak = "$argon2id$v=19$m=4096,t=1,p=1$c29tZXNhbHQ$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    expect(needsRehash(weak)).toBe(true);
  });

  it("rejects a wrong password, and a corrupt hash, without throwing", async () => {
    const hash = await hashPassword(PASSWORD);
    expect(await verifyPassword(hash, "wrong")).toBe(false);
    // A corrupt row must mean "does not match", not a 500 - and must not be
    // distinguishable from a wrong password.
    expect(await verifyPassword("not-a-hash", PASSWORD)).toBe(false);
    expect(await verifyPassword("", PASSWORD)).toBe(false);
  });

  it("requires length rather than composition", () => {
    // "one uppercase, one digit, one symbol" reliably produces Password1!.
    expect(passwordProblems("Sh0rt!")).toHaveLength(1);
    expect(passwordProblems("all lowercase and quite long")).toEqual([]);
  });
});

describeDb("5.6 sessions", () => {
  it("resolves a freshly issued session to its analyst", async () => {
    const { token } = await issueSession(analystId);
    const identity = await resolveSession(token);
    expect(identity?.email).toBe(EMAIL);
    expect(identity?.duty).toBe("operator");
  });

  it("stores a digest, not the token", async () => {
    // A leaked table must not contain working credentials.
    const { token } = await issueSession(analystId);
    const rows = await query<{ hit: string }>(
      `SELECT count(*)::text AS hit FROM access_grant
        WHERE encode(token_digest, 'escape') LIKE '%' || $1 || '%'`,
      [token],
    );
    expect(rows[0].hit).toBe("0");
  });

  it("ROTATES: logging in kills the session the caller arrived with", async () => {
    // Session fixation. An attacker who plants a token before login must not
    // find it upgraded afterwards.
    const first = await issueSession(analystId);
    expect(await resolveSession(first.token)).not.toBeNull();

    const second = await issueSession(analystId, {}, first.token);

    expect(await resolveSession(first.token)).toBeNull();
    expect(await resolveSession(second.token)).not.toBeNull();
    expect(second.token).not.toBe(first.token);
  });

  it("revokes server-side, so a stolen token stops working", async () => {
    const { token } = await issueSession(analystId);
    await revokeSession(token);
    expect(await resolveSession(token)).toBeNull();
  });

  it("revokes every session at once", async () => {
    const a = await issueSession(analystId);
    const b = await issueSession(analystId);
    expect(await revokeAllSessions(analystId)).toBe(2);
    expect(await resolveSession(a.token)).toBeNull();
    expect(await resolveSession(b.token)).toBeNull();
  });

  it("rejects an expired session", async () => {
    const { token } = await issueSession(analystId);
    await query(
      `UPDATE access_grant
          SET issued_at = now() - interval '2 days'
            , expires_at = now() - interval '1 day'
        WHERE analyst_id = $1`,
      [analystId],
    );
    expect(await resolveSession(token)).toBeNull();
  });
});

describeDb("7.9 the login endpoint", () => {
  it("signs in and sets a hardened cookie", async () => {
    const res = await login();
    expect(res.status).toBe(200);

    const cookie = res.headers.get("set-cookie") ?? "";
    expect(cookie).toContain(SESSION_COOKIE);
    // A script on the page must not be able to read the login token.
    expect(cookie).toContain("HttpOnly");
    // An attacker's page must not have this attached to its forged request.
    expect(cookie).toContain("SameSite=Strict");
  });

  it("does NOT put the token in the body", async () => {
    // Returning it would hand it straight back to the JavaScript that
    // HttpOnly exists to keep it away from.
    const body = await (await login()).json();
    expect(JSON.stringify(body)).not.toContain(SESSION_COOKIE);
    expect(body.email).toBe(EMAIL);
    expect(body.duty).toBe("operator");
  });

  it("omits Secure over plain http, so localhost login works", async () => {
    // Sending Secure over http makes the browser DISCARD the cookie and login
    // fails silently - the same self-inflicted wound as HSTS over http.
    const cookie = (await login()).headers.get("set-cookie") ?? "";
    expect(cookie).not.toContain("Secure");
  });

  it("gives ONE message for a wrong password and a missing account", async () => {
    // Different messages hand an attacker a free list of valid addresses.
    const wrongPassword = await (await login(EMAIL, "definitely not it")).json();
    const noSuchUser = await (await login("nobody@example.test", PASSWORD)).json();
    expect(wrongPassword.error).toBe(noSuchUser.error);
  });

  it("takes similar time for a missing account as for a wrong password", async () => {
    // USER ENUMERATION BY STOPWATCH. If a missing account returns instantly
    // and a real one spends time hashing, the response time is the leak - no
    // error message required.
    const time = async (email: string) => {
      const started = performance.now();
      await login(email, "definitely not the password");
      return performance.now() - started;
    };

    // Warm the dummy hash and the connection first, or the first call pays
    // for both and the comparison measures the wrong thing.
    await time("warmup@example.test");

    const real = await time(EMAIL);
    const missing = await time("nobody-here@example.test");

    // Generous: argon2 timing varies with machine load. The bug this catches
    // is an ORDER OF MAGNITUDE difference - an instant return versus a hash.
    const ratio = Math.max(real, missing) / Math.max(1, Math.min(real, missing));
    expect(ratio).toBeLessThan(5);
  });

  it("refuses an empty email or password", async () => {
    expect((await login("", PASSWORD)).status).toBe(400);
    expect((await login(EMAIL, "")).status).toBe(400);
  });

  it("re-hashes a weak stored hash during a successful login", async () => {
    // The plaintext exists only during a successful login, so that is the
    // only chance to upgrade a row made with weaker parameters. Users are
    // migrated as they arrive and nobody is told anything.
    //
    // A real argon2 hash at weak settings, so verification still SUCCEEDS -
    // the point is that a correct password with an outdated hash gets both a
    // session and an upgrade.
    const argon2 = (await import("argon2")).default;
    const weak = await argon2.hash(PASSWORD, {
      type: argon2.argon2id,
      memoryCost: 8192,
      timeCost: 1,
      parallelism: 1,
    });
    expect(needsRehash(weak)).toBe(true);

    await query("UPDATE analyst SET secret_digest = $2 WHERE analyst_id = $1", [
      analystId,
      weak,
    ]);

    expect((await login()).status).toBe(200);

    const after = await query<{ secret_digest: string }>(
      "SELECT secret_digest FROM analyst WHERE analyst_id = $1",
      [analystId],
    );
    expect(after[0].secret_digest).not.toBe(weak);
    expect(needsRehash(after[0].secret_digest)).toBe(false);
    // And the upgraded hash still matches the same password.
    expect(await verifyPassword(after[0].secret_digest, PASSWORD)).toBe(true);
  });
});

function signup(email: string, password: string) {
  return fetch(`${base}/api/auth/signup`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
}

describeDb("self-signup", () => {
  const NEW_EMAIL = "fresh-signup@example.test";
  const LONG_PASSWORD = "a brand new reviewer account password";

  it("creates an account at duty='reviewer', never operator", async () => {
    const res = await signup(NEW_EMAIL, LONG_PASSWORD);
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.email).toBe(NEW_EMAIL);
    expect(body.duty).toBe("reviewer");

    const rows = await query<{ duty: string }>(
      "SELECT duty FROM analyst WHERE email_address = $1",
      [NEW_EMAIL],
    );
    expect(rows[0].duty).toBe("reviewer");
  });

  it("signs the new account in immediately - same cookie shape as login", async () => {
    const res = await signup(NEW_EMAIL, LONG_PASSWORD);
    const cookie = res.headers.get("set-cookie") ?? "";
    expect(cookie).toContain(SESSION_COOKIE);
    expect(cookie).toContain("HttpOnly");

    const me = await fetch(`${base}/api/auth/me`, {
      headers: { cookie: cookie.split(";")[0] },
    });
    expect(me.status).toBe(200);
    expect((await me.json()).email).toBe(NEW_EMAIL);
  });

  it("rejects a password under the minimum length", async () => {
    const res = await signup(NEW_EMAIL, "too short");
    expect(res.status).toBe(400);
  });

  it("rejects a malformed email", async () => {
    const res = await signup("not-an-email", LONG_PASSWORD);
    expect(res.status).toBe(400);
  });

  it("refuses a duplicate email rather than silently overwriting it", async () => {
    const first = await signup(NEW_EMAIL, LONG_PASSWORD);
    expect(first.status).toBe(201);

    const second = await signup(NEW_EMAIL, "a completely different passphrase");
    expect(second.status).toBe(409);

    // The original account's password must be untouched by the rejected
    // second attempt.
    const stillWorks = await login(NEW_EMAIL, LONG_PASSWORD);
    expect(stillWorks.status).toBe(200);
  });
});

describeDb("7.9 me and logout", () => {
  it("identifies the caller from the cookie alone", async () => {
    const cookie = cookieFrom(await login());
    const res = await fetch(`${base}/api/auth/me`, { headers: { cookie } });
    expect(res.status).toBe(200);
    expect((await res.json()).email).toBe(EMAIL);
  });

  it("401s without a session", async () => {
    expect((await fetch(`${base}/api/auth/me`)).status).toBe(401);
  });

  it("logging out kills the session server-side, not just in the browser", async () => {
    const cookie = cookieFrom(await login());
    expect((await fetch(`${base}/api/auth/me`, { headers: { cookie } })).status).toBe(200);

    await fetch(`${base}/api/auth/logout`, { method: "POST", headers: { cookie } });

    // Replaying the SAME cookie must now fail. If it did not, "log out" would
    // mean nothing to anyone holding a stolen copy.
    expect((await fetch(`${base}/api/auth/me`, { headers: { cookie } })).status).toBe(401);
  });

  it("logging out is idempotent and never errors", async () => {
    const res = await fetch(`${base}/api/auth/logout`, { method: "POST" });
    expect(res.status).toBe(200);
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
  });
});
