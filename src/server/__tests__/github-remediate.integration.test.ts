/**
 * Integration test for the operator-triggered GitHub scan/remediate routes
 * (7.15).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * WHAT THIS FILE DOES NOT COVER, AND WHY
 *   A 200 from dependency-scan or remediate requires a real GitHub App JWT
 *   (appJwt signs with GITHUB_APP_PRIVATE_KEY) and a mocked token-exchange
 *   call behind it - machinery this file would have to stand up only to
 *   re-prove what github-client.test.ts and remediate.test.ts already prove
 *   at the layer that actually calls GitHub. What is new and worth testing
 *   here is the boundary in front of all that: ownedInstallationToken runs
 *   BEFORE any GitHub call, so the 401/403 cases below never reach the JWT
 *   code path at all - which is also why they are cheap and reliable to
 *   test without that machinery.
 */
// Both emails: the outsider is a real operator too (passes requireOperator),
// just one who has not connected a GitHub installation of their own - see
// the comment above recordInstallation below. Only this allowlist was
// missing that distinction; ALLOWED_OPERATORS is not a stand-in for it.
process.env.ALLOWED_OPERATORS = "ghrem-test-operator@example.test,ghrem-test-outsider@example.test";

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { hashPassword } from "../05-auth/password.js";
import { issueSession, SESSION_COOKIE } from "../05-auth/session.js";
import { requireOperator } from "../05-auth/access.js";
import {
  githubReposRoute,
  dependencyScanRoute,
  remediateRoute,
} from "../07-routes/github-remediate.js";
import { recordInstallation } from "../02-data/github-installation.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

const OPERATOR_EMAIL = "ghrem-test-operator@example.test";
const OUTSIDER_EMAIL = "ghrem-test-outsider@example.test";

let server: Server;
let base: string;
let operatorId: number;
let outsiderId: number;
const OWNED_INSTALLATION_ID = 900001;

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
  app.get("/api/github/repos", requireOperator, githubReposRoute);
  app.post("/api/github/dependency-scan", requireOperator, dependencyScanRoute);
  app.post("/api/github/remediate", requireOperator, remediateRoute);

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
    method: body ? "POST" : "GET",
    headers: {
      "Content-Type": "application/json",
      ...(cookie ? { Cookie: `${SESSION_COOKIE}=${cookie}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
}

const VALID_REMEDIATION = {
  package: "lodash",
  ecosystem: "npm",
  currentVersion: "4.17.15",
  fixedVersion: "4.17.19",
  transitive: false,
  advisoryId: "CVE-2020-8203",
};

describeDb("7.15 GitHub scan/remediate routes", () => {
  it("refuses every route with no session", async () => {
    expect((await call("/api/github/repos")).status).toBe(401);
    expect(
      (await call("/api/github/dependency-scan", undefined, { installationId: 1, repo: "a/b", ref: "main" }))
        .status,
    ).toBe(401);
    expect(
      (await call("/api/github/remediate", undefined, { installationId: 1, repo: "a/b", remediation: VALID_REMEDIATION }))
        .status,
    ).toBe(401);
  });

  it("lists no repos for an operator who connected nothing", async () => {
    const { token } = await issueSession(outsiderId);
    const res = await call("/api/github/repos", token);
    expect(res.status).toBe(200);
    expect((await res.json()).repos).toEqual([]);
  });

  it("refuses a dependency scan against an installation the caller does not own", async () => {
    const { token } = await issueSession(outsiderId);
    const res = await call("/api/github/dependency-scan", token, {
      installationId: OWNED_INSTALLATION_ID,
      repo: "acme/widgets",
      ref: "main",
    });
    expect(res.status).toBe(403);
  });

  it("refuses a remediation PR against an installation the caller does not own", async () => {
    const { token } = await issueSession(outsiderId);
    const res = await call("/api/github/remediate", token, {
      installationId: OWNED_INSTALLATION_ID,
      repo: "acme/widgets",
      remediation: VALID_REMEDIATION,
    });
    expect(res.status).toBe(403);
  });

  it("refuses a remediation payload with a package name shaped to break out of the field", async () => {
    const { token } = await issueSession(operatorId);
    const res = await call("/api/github/remediate", token, {
      installationId: OWNED_INSTALLATION_ID,
      repo: "acme/widgets",
      remediation: { ...VALID_REMEDIATION, package: '" }, "evil": "payload' },
    });
    expect(res.status).toBe(400);
  });

  it("rejects a scan request missing a required field before touching ownership", async () => {
    const { token } = await issueSession(operatorId);
    const res = await call("/api/github/dependency-scan", token, {
      installationId: OWNED_INSTALLATION_ID,
      repo: "acme/widgets",

    });
    expect(res.status).toBe(400);
  });
});
