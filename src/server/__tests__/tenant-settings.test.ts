/**
 * Tenant provider key routes (tenant-settings.ts) - setting and clearing a
 * tenant's own bring-your-own-key.
 *
 * Needs a database: both routes write to the tenant row, and requireTenant
 * needs a real tenant_access_grant to resolve a session from.
 */
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { requireTenant } from "../05-auth/access.js";
import {
  tenantKeyStatusRoute,
  setTenantKeyRoute,
  clearTenantKeyRoute,
} from "../07-routes/tenant-settings.js";
import { issueTenantSession, tenantSessionCookie } from "../05-auth/tenant-session.js";
import { decryptApiKey } from "../05-auth/tenant-keys.js";
import { hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let app: ReturnType<typeof express>;
let server: Server;
let base: string;

beforeAll(async () => {
  app = express();
  app.use(express.json());
  app.get("/api/tenant/key", requireTenant, tenantKeyStatusRoute);
  app.post("/api/tenant/key", requireTenant, setTenantKeyRoute);
  app.delete("/api/tenant/key", requireTenant, clearTenantKeyRoute);
  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

beforeEach(() => {
  process.env.TENANT_KEY_ENCRYPTION_KEY = randomBytes(32).toString("base64");
});

afterEach(() => {
  delete process.env.TENANT_KEY_ENCRYPTION_KEY;
});

describe("tenant key routes - unauthenticated", () => {
  it("refuses to set a key with no tenant session", async () => {
    const res = await fetch(`${base}/api/tenant/key`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ provider: "qwen", apiKey: "sk-whatever" }),
    });
    expect(res.status).toBe(401);
  });
});

describeDb("tenant key routes - with a signed-in tenant", () => {
  async function makeTenantCookie(githubUserId: number): Promise<string> {
    const rows = await query<{ tenant_id: string }>(
      `INSERT INTO tenant (github_user_id, github_login) VALUES ($1, $2)
       RETURNING tenant_id`,
      [githubUserId, `tenant-${githubUserId}`],
    );
    const tenantId = Number(rows[0].tenant_id);
    const { token, expiresAt } = await issueTenantSession(tenantId);
    const cookie = tenantSessionCookie(token, expiresAt, false).split(";")[0];
    return cookie;
  }

  beforeEach(async () => {
    await query("TRUNCATE tenant_access_grant, tenant RESTART IDENTITY CASCADE");
  });

  it("rejects an unknown provider", async () => {
    const cookie = await makeTenantCookie(5001);
    const res = await fetch(`${base}/api/tenant/key`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ provider: "openai", apiKey: "sk-whatever" }),
    });
    expect(res.status).toBe(400);
  });

  it("rejects an empty apiKey", async () => {
    const cookie = await makeTenantCookie(5002);
    const res = await fetch(`${base}/api/tenant/key`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ provider: "qwen", apiKey: "" }),
    });
    expect(res.status).toBe(400);
  });

  it("stores the key encrypted and never echoes it back", async () => {
    const cookie = await makeTenantCookie(5003);
    const res = await fetch(`${base}/api/tenant/key`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ provider: "anthropic", apiKey: "sk-ant-real-looking-test-key" }),
    });

    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toEqual({ provider: "anthropic", configured: true });
    expect(JSON.stringify(body)).not.toContain("sk-ant-real-looking-test-key");

    const rows = await query<{ provider: string; encrypted_key: Buffer }>(
      "SELECT provider, encrypted_key FROM tenant WHERE github_user_id = 5003",
    );
    expect(rows[0].provider).toBe("anthropic");
    // Stored as encrypted bytes, not plaintext - and it decrypts back to
    // exactly what was sent, proving the route used the real encryption
    // path rather than, say, storing a hash.
    expect(Buffer.isBuffer(rows[0].encrypted_key)).toBe(true);
    expect(decryptApiKey(rows[0].encrypted_key)).toBe("sk-ant-real-looking-test-key");
  });

  it("clearing removes provider, encrypted_key, and key_added_at together", async () => {
    const cookie = await makeTenantCookie(5004);
    await fetch(`${base}/api/tenant/key`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ provider: "qwen", apiKey: "sk-to-be-cleared" }),
    });

    const res = await fetch(`${base}/api/tenant/key`, { method: "DELETE", headers: { cookie } });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ configured: false });

    const rows = await query<{
      provider: string | null;
      encrypted_key: Buffer | null;
      key_added_at: string | null;
    }>("SELECT provider, encrypted_key, key_added_at FROM tenant WHERE github_user_id = 5004");
    expect(rows[0].provider).toBeNull();
    expect(rows[0].encrypted_key).toBeNull();
    expect(rows[0].key_added_at).toBeNull();
  });

  it("one tenant setting a key never touches another tenant's row", async () => {
    const aliceCookie = await makeTenantCookie(5005);
    const bobCookie = await makeTenantCookie(5006);

    await fetch(`${base}/api/tenant/key`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: aliceCookie },
      body: JSON.stringify({ provider: "qwen", apiKey: "sk-alice-key" }),
    });

    const bobRow = await query<{ provider: string | null }>(
      "SELECT provider FROM tenant WHERE github_user_id = 5006",
    );
    expect(bobRow[0].provider).toBeNull();
  });

  it("reports not configured before any key is set", async () => {
    const cookie = await makeTenantCookie(5007);
    const res = await fetch(`${base}/api/tenant/key`, { headers: { cookie } });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ provider: null, configured: false, keyAddedAt: null });
  });

  it("reports provider and configured, but never the key itself, once one is set", async () => {
    const cookie = await makeTenantCookie(5008);
    await fetch(`${base}/api/tenant/key`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ provider: "anthropic", apiKey: "sk-ant-status-check" }),
    });

    const res = await fetch(`${base}/api/tenant/key`, { headers: { cookie } });
    const body = await res.json();
    expect(body.provider).toBe("anthropic");
    expect(body.configured).toBe(true);
    expect(body.keyAddedAt).not.toBeNull();
    expect(JSON.stringify(body)).not.toContain("sk-ant-status-check");
  });
});
