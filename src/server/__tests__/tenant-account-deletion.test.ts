/**
 * Tenant account deletion (tenant-settings.ts's deleteTenantAccountRoute,
 * phase 6) - the deliberate, not-automatic part of multi-tenancy.
 *
 * Needs a database: this is entirely about what a real DELETE statement
 * does against real foreign keys (CASCADE for findings, RESTRICT for
 * billing history), which a stub cannot exercise.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { hasDatabase, query } from "../02-data/pool.js";
import { deleteTenantAccountRoute } from "../07-routes/tenant-settings.js";
import { issueTenantSession, resolveTenantSession } from "../05-auth/tenant-session.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let app: ReturnType<typeof express>;
let server: Server;
let base: string;

beforeAll(async () => {
  app = express();
  app.use((req, _res, next) => {
    const id = req.headers["x-test-tenant-id"];
    if (id) req.tenant = { tenantId: Number(id), githubLogin: "test-tenant" } as never;
    next();
  });
  app.delete("/api/tenant/account", deleteTenantAccountRoute);
  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

async function makeTenant(githubUserId: number): Promise<number> {
  const rows = await query<{ tenant_id: string }>(
    `INSERT INTO tenant (github_user_id, github_login) VALUES ($1, $2) RETURNING tenant_id`,
    [githubUserId, `tenant-${githubUserId}`],
  );
  return Number(rows[0].tenant_id);
}

function deleteAccount(tenantId: number) {
  return fetch(`${base}/api/tenant/account`, {
    method: "DELETE",
    headers: { "x-test-tenant-id": String(tenantId) },
  });
}

describeDb("7.6 account deletion with no billing history", () => {
  beforeEach(async () => {
    await query(
      "TRUNCATE spend_entry, spend_window, tenant_access_grant, weakness_identity, inspection, tenant RESTART IDENTITY CASCADE",
    );
  });

  it("deletes cleanly in one call", async () => {
    const tenantId = await makeTenant(8001);
    const res = await deleteAccount(tenantId);

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ deleted: true });

    const rows = await query("SELECT 1 FROM tenant WHERE tenant_id = $1", [tenantId]);
    expect(rows).toHaveLength(0);
  });

  it("takes the tenant's findings with it", async () => {
    const tenantId = await makeTenant(8002);
    await query(
      `INSERT INTO weakness_identity (fingerprint, category, gravity, gravity_order, tenant_id)
       VALUES (decode($1, 'hex'), 'SQL Injection', 'HIGH', 1, $2)`,
      ["ee".padEnd(64, "0"), tenantId],
    );

    await deleteAccount(tenantId);

    const rows = await query("SELECT 1 FROM weakness_identity WHERE tenant_id = $1", [tenantId]);
    expect(rows).toHaveLength(0);
  });

  it("clears the session cookie", async () => {
    const tenantId = await makeTenant(8003);
    const res = await deleteAccount(tenantId);
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
  });

  it("404s for an account that no longer exists", async () => {
    const tenantId = await makeTenant(8004);
    await deleteAccount(tenantId);
    const second = await deleteAccount(tenantId);
    expect(second.status).toBe(404);
  });
});

describeDb("7.6 account deletion with real billing history", () => {
  beforeEach(async () => {
    await query(
      "TRUNCATE spend_entry, spend_window, tenant_access_grant, weakness_identity, inspection, tenant RESTART IDENTITY CASCADE",
    );
  });

  async function makeTenantWithSpend(githubUserId: number): Promise<number> {
    const tenantId = await makeTenant(githubUserId);
    await query(
      `INSERT INTO spend_window (scope, period_label, tenant_id, ceiling_usd, charged_usd)
       VALUES ('tenant_monthly', '2026-01', $1, 50, 0.42)`,
      [tenantId],
    );
    return tenantId;
  }

  it("is refused, with a clear reason, rather than silently failing", async () => {
    const tenantId = await makeTenantWithSpend(8005);
    const res = await deleteAccount(tenantId);

    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.pendingDeletion).toBe(true);
    expect(body.error).toMatch(/billing history/i);
  });

  it("leaves the tenant row and its billing history completely untouched", async () => {
    const tenantId = await makeTenantWithSpend(8006);
    await deleteAccount(tenantId);

    const tenantRows = await query<{ deleted_at: string | null }>(
      "SELECT deleted_at FROM tenant WHERE tenant_id = $1",
      [tenantId],
    );
    expect(tenantRows).toHaveLength(1);
    // The row survives, but IS marked - see the next test for why that
    // matters even though the hard delete could not finish.
    expect(tenantRows[0].deleted_at).not.toBeNull();

    const windowRows = await query<{ charged_usd: string }>(
      "SELECT charged_usd FROM spend_window WHERE tenant_id = $1",
      [tenantId],
    );
    expect(Number(windowRows[0].charged_usd)).toBeCloseTo(0.42, 6);
  });

  it("signs the tenant out immediately, even though the row could not be removed", async () => {
    const tenantId = await makeTenantWithSpend(8007);
    const { token } = await issueTenantSession(tenantId);
    expect(await resolveTenantSession(token)).not.toBeNull();

    await deleteAccount(tenantId);

    // Same token, now refused - resolveTenantSession's own deleted_at
    // check (05-auth/tenant-session.ts) is what makes this true, not
    // anything this route does to the session table directly.
    expect(await resolveTenantSession(token)).toBeNull();
  });

  it("clears the session cookie even on the refused path", async () => {
    const tenantId = await makeTenantWithSpend(8008);
    const res = await deleteAccount(tenantId);
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
  });
});
