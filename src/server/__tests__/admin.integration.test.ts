/**
 * Integration test for the admin overview route (7.14).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * ALLOWED_OPERATORS is set here, before the imports below, for a human
 * reading top to bottom - but 05-auth/access.ts reads it fresh on every
 * call rather than once at module load, which is the part actually making
 * this safe. ES module imports evaluate before the importing file's own
 * top-level statements do, so a one-time read in access.ts would see this
 * line as not having run yet, no matter where it sits in this file.
 */
process.env.ALLOWED_OPERATORS = "admin-test-operator@example.test";

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { hashPassword } from "../05-auth/password.js";
import { issueSession, SESSION_COOKIE } from "../05-auth/session.js";
import { requireOperator } from "../05-auth/access.js";
import { adminOverviewRoute } from "../07-routes/admin.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

const OPERATOR_EMAIL = "admin-test-operator@example.test";
const OUTSIDER_EMAIL = "admin-test-outsider@example.test";

let server: Server;
let base: string;
let operatorId: number;
let outsiderId: number;

beforeAll(async () => {
  if (!live) return;

  await query("DELETE FROM analyst WHERE email_address LIKE '%@example.test'");
  const hash = await hashPassword("a-long-enough-passphrase");
  const rows = await query<{ email_address: string; analyst_id: string }>(
    `INSERT INTO analyst (email_address, secret_digest, duty)
     VALUES ($1, $3, 'operator'), ($2, $3, 'reviewer')
     RETURNING email_address, analyst_id`,
    [OPERATOR_EMAIL, OUTSIDER_EMAIL, hash],
  );
  operatorId = Number(rows.find((r) => r.email_address === OPERATOR_EMAIL)!.analyst_id);
  outsiderId = Number(rows.find((r) => r.email_address === OUTSIDER_EMAIL)!.analyst_id);

  const app = express();
  app.get("/api/admin/overview", requireOperator, adminOverviewRoute);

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

function call(cookie?: string) {
  return fetch(`${base}/api/admin/overview`, {
    headers: cookie ? { Cookie: `${SESSION_COOKIE}=${cookie}` } : {},
  });
}

describeDb("7.14 /api/admin/overview", () => {
  it("refuses an unauthenticated request", async () => {
    const res = await call();
    expect(res.status).toBe(401);
  });

  it("refuses an authenticated account that is not an allowlisted operator", async () => {
    const { token } = await issueSession(outsiderId);
    const res = await call(token);
    expect(res.status).toBe(403);
  });

  it("serves the overview to an allowlisted operator", async () => {
    const { token } = await issueSession(operatorId);
    const res = await call(token);
    expect(res.status).toBe(200);

    const body = await res.json();
    expect(body.available).toBe(true);
    expect(body.budget).toMatchObject({
      dailyRemainingUsd: expect.any(Number),
      monthlyRemainingUsd: expect.any(Number),
    });
    expect(Array.isArray(body.inspections)).toBe(true);
    expect(Array.isArray(body.ledger)).toBe(true);
    expect(Array.isArray(body.events)).toBe(true);
  });
});
