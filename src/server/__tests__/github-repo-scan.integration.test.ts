/**
 * Integration test for the operator-triggered whole-repo scan routes
 * (07-routes/github-repo-scan.ts).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * Same scope as github-remediate.integration.test.ts and the same reason:
 * actually walking a tree and fetching file content needs a real GitHub App
 * JWT and a mocked token exchange behind it, which github-client.test.ts
 * already proves at the layer that calls GitHub. What belongs here is the
 * boundary in front of that - ownedInstallationToken runs before any
 * GitHub call, so the 401/403/400 cases below never reach it.
 */
process.env.ALLOWED_OPERATORS =
  "ghscan-test-operator@example.test,ghscan-test-outsider@example.test";

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { hashPassword } from "../05-auth/password.js";
import { issueSession, SESSION_COOKIE } from "../05-auth/session.js";
import { requireOperator } from "../05-auth/access.js";
import { repoScanPreviewRoute, repoScanRunRoute } from "../07-routes/github-repo-scan.js";
import { recordInstallation } from "../02-data/github-installation.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

const OPERATOR_EMAIL = "ghscan-test-operator@example.test";
const OUTSIDER_EMAIL = "ghscan-test-outsider@example.test";

let server: Server;
let base: string;
let operatorId: number;
let outsiderId: number;
const OWNED_INSTALLATION_ID = 900002;

beforeAll(async () => {
  if (!live) return;

  await query("DELETE FROM analyst WHERE email_address LIKE '%@example.test'");
  await query("DELETE FROM github_installation WHERE installation_id = $1", [
    OWNED_INSTALLATION_ID,
  ]);

  const hash = await hashPassword("a-long-enough-passphrase");
  const rows = await query<{ email_address: string; analyst_id: string }>(
    `INSERT INTO analyst (email_address, secret_digest, duty)
     VALUES ($1, $3, 'operator'), ($2, $3, 'operator')
     RETURNING email_address, analyst_id`,
    [OPERATOR_EMAIL, OUTSIDER_EMAIL, hash],
  );
  operatorId = Number(rows.find((r) => r.email_address === OPERATOR_EMAIL)!.analyst_id);
  outsiderId = Number(rows.find((r) => r.email_address === OUTSIDER_EMAIL)!.analyst_id);

  // Only the operator account owns this installation - outsider is a real
  // operator (passes requireOperator) but connected nothing.
  await recordInstallation(OWNED_INSTALLATION_ID, "acme", operatorId);

  const app = express();
  app.use(express.json());
  app.post("/api/github/repo-scan/preview", requireOperator, repoScanPreviewRoute);
  app.post("/api/github/repo-scan", requireOperator, repoScanRunRoute);

  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  if (!live) return;
  await new Promise<void>((r) => server.close(() => r()));
  await query("DELETE FROM github_installation WHERE installation_id = $1", [
    OWNED_INSTALLATION_ID,
  ]);
  await query("DELETE FROM analyst WHERE email_address LIKE '%@example.test'");
  await closeDatabase();
});

function call(path: string, cookie?: string, body?: unknown) {
  return fetch(`${base}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(cookie ? { Cookie: `${SESSION_COOKIE}=${cookie}` } : {}),
    },
    body: JSON.stringify(body ?? {}),
  });
}

const TARGET = { installationId: 900002, repo: "acme/widgets", ref: "main" };

describeDb("operator-triggered whole-repo scan routes", () => {
  it("refuses preview and run with no session", async () => {
    expect((await call("/api/github/repo-scan/preview", undefined, TARGET)).status).toBe(401);
    expect((await call("/api/github/repo-scan", undefined, TARGET)).status).toBe(401);
  });

  it("refuses a preview against an installation the caller does not own", async () => {
    const { token } = await issueSession(outsiderId);
    const res = await call("/api/github/repo-scan/preview", token, TARGET);
    expect(res.status).toBe(403);
  });

  it("refuses a run against an installation the caller does not own", async () => {
    const { token } = await issueSession(outsiderId);
    const res = await call("/api/github/repo-scan", token, TARGET);
    expect(res.status).toBe(403);
  });

  it("rejects a preview missing a required field before touching ownership", async () => {
    const { token } = await issueSession(operatorId);
    const res = await call("/api/github/repo-scan/preview", token, {
      installationId: TARGET.installationId,
      repo: TARGET.repo,

    });
    expect(res.status).toBe(400);
  });

  it("rejects a run missing a required field before touching ownership", async () => {
    const { token } = await issueSession(operatorId);
    const res = await call("/api/github/repo-scan", token, {
      repo: TARGET.repo,
      ref: TARGET.ref,

    });
    expect(res.status).toBe(400);
  });
});
