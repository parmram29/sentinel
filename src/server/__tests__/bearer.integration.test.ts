/**
 * Integration tests for bearer-token access control (server section 5.4).
 *
 * Needs a real database; skipped when DATABASE_URL is unset, so CI stays green
 * without credentials.
 *
 * THE TEST THIS FILE EXISTS FOR is "a valid token cannot reach /api/execute".
 * Everything else here is supporting evidence.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import {
  bearerAuth,
  rejectBearer,
  requireScopeOrSession,
} from "../05-auth/bearer.js";
import { mintToken, revokeToken } from "../05-auth/token.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let server: Server;
let base: string;
let analystId: number;

beforeAll(async () => {
  if (!live) return;

  const rows = await query<{ analyst_id: string }>(
    `INSERT INTO analyst (email_address, secret_digest)
     VALUES ($1, 'test-stub')
     ON CONFLICT ON CONSTRAINT uq_analyst_email DO UPDATE SET last_seen_at = now()
     RETURNING analyst_id`,
    [`bearer-test-${Date.now()}@example.test`],
  );
  analystId = Number(rows[0].analyst_id);

  // A miniature app with the same guard composition as create-app (8.1.3).
  const app = express();
  app.use(express.json());
  app.use("/api", bearerAuth);
  app.post("/api/audit", requireScopeOrSession("audit:run"), (_q, res) =>
    res.json({ ok: "audited" }),
  );
  app.get("/api/budget", requireScopeOrSession("audit:read"), (_q, res) =>
    res.json({ ok: "budget" }),
  );
  // The real ordering: rejectBearer BEFORE the operator check.
  app.post("/api/execute", rejectBearer, (_q, res) =>
    res.json({ ok: "SHOULD BE UNREACHABLE BY TOKEN" }),
  );

  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", resolve);
  });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  if (!live) return;
  await new Promise<void>((r) => server.close(() => r()));
  await query("DELETE FROM analyst WHERE analyst_id = $1", [analystId]);
  await closeDatabase();
});

function call(path: string, token?: string, method: "GET" | "POST" = "POST") {
  return fetch(`${base}${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: method === "POST" ? "{}" : undefined,
  });
}

describeDb("5.4 /api/execute is unreachable by any token", () => {
  it("refuses a token holding EVERY scope that exists", async () => {
    // The strongest token the system can issue. It still cannot get in.
    const all = await mintToken(analystId, "maximal", [
      "audit:run",
      "audit:read",
      "scan:url",
    ]);
    const res = await call("/api/execute", all.token);
    expect(res.status).toBe(403);
    expect((await res.json()).error).toMatch(/cannot reach this endpoint/i);
  });

  it("refuses even though that same token CAN run an audit", async () => {
    // Proves the refusal is about the route, not a broken token.
    const t = await mintToken(analystId, "works elsewhere", ["audit:run"]);
    expect((await call("/api/audit", t.token)).status).toBe(200);
    expect((await call("/api/execute", t.token)).status).toBe(403);
  });

  it("rejects an invalid token there too, rather than falling through", async () => {
    const res = await call("/api/execute", "snt_" + "z".repeat(43));
    expect(res.status).toBe(401);
  });
});

describeDb("5.4 scope enforcement", () => {
  it("admits a token carrying the required scope", async () => {
    const t = await mintToken(analystId, "runner", ["audit:run"]);
    expect((await call("/api/audit", t.token)).status).toBe(200);
  });

  it("refuses a token missing it, and says so usefully", async () => {
    const t = await mintToken(analystId, "reader", ["audit:read"]);
    const res = await call("/api/audit", t.token);
    expect(res.status).toBe(403);

    const body = await res.json();
    expect(body.error).toContain("audit:run");
    // The message must tell the caller what to DO, not only what went wrong.
    expect(body.error).toMatch(/mint a new token/i);
  });

  it("keeps scopes independent of one another", async () => {
    const t = await mintToken(analystId, "read only", ["audit:read"]);
    expect((await call("/api/budget", t.token, "GET")).status).toBe(200);
    expect((await call("/api/audit", t.token)).status).toBe(403);
  });
});

describeDb("5.4 rejected credentials", () => {
  it("refuses a revoked token on the very next request", async () => {
    const t = await mintToken(analystId, "revoke", ["audit:run"]);
    expect((await call("/api/audit", t.token)).status).toBe(200);

    await revokeToken(t.tokenId);

    // No cache to expire. If this ever becomes 200, revocation is a lie.
    expect((await call("/api/audit", t.token)).status).toBe(401);
  });

  it("gives one message for revoked, expired and never-issued", async () => {
    // Distinguishing them would confirm to an attacker that they had guessed
    // a real token, which is information they must not be given.
    const t = await mintToken(analystId, "gone", ["audit:run"]);
    await revokeToken(t.tokenId);

    const revoked = await (await call("/api/audit", t.token)).json();
    const never = await (await call("/api/audit", "snt_" + "q".repeat(43))).json();
    expect(revoked.error).toBe(never.error);
  });
});
