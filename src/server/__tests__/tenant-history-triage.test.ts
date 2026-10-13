/**
 * Tenant-scoped history (history.ts's tenantHistoryRoute/
 * tenantHistoryItemRoute) and triage (tenant-triage.ts) - the places
 * phases 5 and 7 let a tenant read or change data that must stay scoped
 * to only their own.
 *
 * Needs a database: every route here queries/updates real inspection and
 * weakness_identity rows.
 */
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express from "express";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { hasDatabase, query } from "../02-data/pool.js";
import { tenantHistoryRoute, tenantHistoryItemRoute } from "../07-routes/history.js";
import { tenantTriageRoute } from "../07-routes/tenant-triage.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

let app: ReturnType<typeof express>;
let server: Server;
let base: string;

beforeAll(async () => {
  app = express();
  app.use(express.json());
  // Same stand-in pattern as audit-tenant-e2e: a header injects req.tenant
  // directly rather than driving a real OAuth sign-in to reach these
  // routes, which requireTenant itself already has its own tests for.
  app.use((req, _res, next) => {
    const id = req.headers["x-test-tenant-id"];
    if (id) req.tenant = { tenantId: Number(id), githubLogin: "test-tenant" } as never;
    next();
  });
  app.get("/api/tenant/history", tenantHistoryRoute);
  app.get("/api/tenant/history/:ref", tenantHistoryItemRoute);
  app.patch("/api/tenant/weakness/:id/triage", tenantTriageRoute);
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

async function makeInspection(tenantId: number, sourceLabel: string): Promise<string> {
  const rows = await query<{ public_ref: string }>(
    `INSERT INTO inspection
       (tenant_id, content_digest, content_bytes, source_label, provider, model_name, run_state, finished_at)
     VALUES ($1, 'x', 1, $2, 'qwen', 'qwen-plus', 'succeeded', now())
     RETURNING public_ref`,
    [tenantId, sourceLabel],
  );
  return rows[0].public_ref;
}

async function makeInspectionWithFinding(
  tenantId: number,
  sourceLabel: string,
  fingerprintSeed: string,
): Promise<{ ref: string; weaknessIdentityId: number }> {
  const weaknessIdentityId = await makeWeaknessIdentity(tenantId, fingerprintSeed);
  const rows = await query<{ inspection_id: string; public_ref: string }>(
    `INSERT INTO inspection
       (tenant_id, content_digest, content_bytes, source_label, provider, model_name, run_state, finished_at)
     VALUES ($1, 'x', 1, $2, 'qwen', 'qwen-plus', 'succeeded', now())
     RETURNING inspection_id, public_ref`,
    [tenantId, sourceLabel],
  );
  await query(
    `INSERT INTO weakness
       (inspection_id, position_in_run, gravity, gravity_order, category, summary, remedy, weakness_identity_id)
     VALUES ($1, 1, 'HIGH', 1, 'SQL Injection', 'test finding', 'fix it', $2)`,
    [Number(rows[0].inspection_id), weaknessIdentityId],
  );
  return { ref: rows[0].public_ref, weaknessIdentityId };
}

async function makeWeaknessIdentity(tenantId: number | null, fingerprintSeed: string): Promise<number> {
  // A real 32-byte fingerprint is overkill here - any distinct bytea
  // works, since these tests are about tenant scoping, not identity.
  const rows = await query<{ weakness_identity_id: string }>(
    `INSERT INTO weakness_identity (fingerprint, category, gravity, gravity_order, tenant_id)
     VALUES (decode($1, 'hex'), 'SQL Injection', 'HIGH', 1, $2)
     RETURNING weakness_identity_id`,
    [fingerprintSeed.padEnd(64, "0"), tenantId],
  );
  return Number(rows[0].weakness_identity_id);
}

function requestAs(tenantId: number) {
  return { headers: { "x-test-tenant-id": String(tenantId), "content-type": "application/json" } };
}

describeDb("7.5 tenant history is scoped per tenant", () => {
  beforeEach(async () => {
    await query("TRUNCATE inspection, tenant RESTART IDENTITY CASCADE");
  });

  it("shows a tenant only their own inspections, not another tenant's", async () => {
    const alice = await makeTenant(7001);
    const bob = await makeTenant(7002);
    await makeInspection(alice, "alice.ts");
    await makeInspection(bob, "bob.ts");

    const res = await fetch(`${base}/api/tenant/history`, requestAs(alice));
    const body = await res.json();

    expect(body.total).toBe(1);
    expect(body.items).toHaveLength(1);
    expect(body.items[0].sourceLabel).toBe("alice.ts");
  });

  it("returns nothing for a tenant with no inspections yet", async () => {
    const alice = await makeTenant(7003);
    const res = await fetch(`${base}/api/tenant/history`, requestAs(alice));
    expect((await res.json()).total).toBe(0);
  });
});

describeDb("7.5 tenant triage is scoped per tenant", () => {
  beforeEach(async () => {
    await query("TRUNCATE weakness_identity, tenant RESTART IDENTITY CASCADE");
  });

  it("lets a tenant dismiss their own finding", async () => {
    const alice = await makeTenant(7004);
    const id = await makeWeaknessIdentity(alice, "aa");

    const res = await fetch(`${base}/api/tenant/weakness/${id}/triage`, {
      method: "PATCH",
      ...requestAs(alice),
      body: JSON.stringify({ triage: "false_positive", note: "test data" }),
    });
    expect(res.status).toBe(200);

    const rows = await query<{ triage: string; triage_note: string | null; triaged_by: string | null }>(
      "SELECT triage, triage_note, triaged_by FROM weakness_identity WHERE weakness_identity_id = $1",
      [id],
    );
    expect(rows[0].triage).toBe("false_positive");
    expect(rows[0].triage_note).toBe("test data");
    // RESUME(tenant-triage-attribution): triaged_by cannot name a tenant,
    // only an analyst - left NULL on purpose, not a bug this test missed.
    expect(rows[0].triaged_by).toBeNull();
  });

  it("refuses to let a tenant triage another tenant's finding", async () => {
    const alice = await makeTenant(7005);
    const bob = await makeTenant(7006);
    const bobsFinding = await makeWeaknessIdentity(bob, "bb");

    const res = await fetch(`${base}/api/tenant/weakness/${bobsFinding}/triage`, {
      method: "PATCH",
      ...requestAs(alice),
      body: JSON.stringify({ triage: "false_positive" }),
    });
    expect(res.status).toBe(404);

    // Unreachable, not merely refused for display purposes - the row
    // underneath must be completely untouched.
    const rows = await query<{ triage: string }>(
      "SELECT triage FROM weakness_identity WHERE weakness_identity_id = $1",
      [bobsFinding],
    );
    expect(rows[0].triage).toBe("open");
  });

  it("refuses an invalid triage value", async () => {
    const alice = await makeTenant(7007);
    const id = await makeWeaknessIdentity(alice, "cc");

    const res = await fetch(`${base}/api/tenant/weakness/${id}/triage`, {
      method: "PATCH",
      ...requestAs(alice),
      body: JSON.stringify({ triage: "confirmed" }),
    });
    expect(res.status).toBe(400);
  });

  it("cannot reach a NULL-tenant (self-hosted/operator) identity either", async () => {
    const alice = await makeTenant(7008);
    const operatorFinding = await makeWeaknessIdentity(null, "dd");

    const res = await fetch(`${base}/api/tenant/weakness/${operatorFinding}/triage`, {
      method: "PATCH",
      ...requestAs(alice),
      body: JSON.stringify({ triage: "accepted" }),
    });
    expect(res.status).toBe(404);
  });
});

describeDb("7.7 tenant history detail exposes weaknessIdentityId/triage", () => {
  beforeEach(async () => {
    await query(
      "TRUNCATE weakness_identity, inspection, tenant RESTART IDENTITY CASCADE",
    );
  });

  it("gives a tenant their own inspection's findings, each carrying a weaknessIdentityId", async () => {
    const alice = await makeTenant(7009);
    const { ref, weaknessIdentityId } = await makeInspectionWithFinding(alice, "alice.ts", "ee");

    const res = await fetch(`${base}/api/tenant/history/${ref}`, requestAs(alice));
    expect(res.status).toBe(200);
    const body = await res.json();

    expect(body.findings).toHaveLength(1);
    expect(body.findings[0].weaknessIdentityId).toBe(weaknessIdentityId);
    // Not yet triaged - the client's history screen uses this to decide
    // which of the two triage buttons, if either, to highlight.
    expect(body.findings[0].triage).toBe("open");
  });

  it("reflects a triage decision made through the triage route", async () => {
    const alice = await makeTenant(7010);
    const { ref, weaknessIdentityId } = await makeInspectionWithFinding(alice, "alice.ts", "ff");

    await fetch(`${base}/api/tenant/weakness/${weaknessIdentityId}/triage`, {
      method: "PATCH",
      ...requestAs(alice),
      body: JSON.stringify({ triage: "accepted" }),
    });

    const res = await fetch(`${base}/api/tenant/history/${ref}`, requestAs(alice));
    const body = await res.json();
    expect(body.findings[0].triage).toBe("accepted");
  });

  it("404s for another tenant's inspection ref rather than leaking it", async () => {
    const alice = await makeTenant(7011);
    const bob = await makeTenant(7012);
    const { ref } = await makeInspectionWithFinding(bob, "bob.ts", "gg");

    const res = await fetch(`${base}/api/tenant/history/${ref}`, requestAs(alice));
    expect(res.status).toBe(404);
  });
});
