/**
 * Integration test for the operator shell's upgrade authorization
 * (08-app/shell-socket.ts).
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * attachShellSocket() hands whoever this resolves successfully for a real
 * bash process, with the server's own full environment - no sandbox
 * beneath it, by design. That makes the identity check on this upgrade the
 * single highest-stakes authorization check in this codebase, and until
 * now nothing proved it actually rejects anyone but an allowlisted
 * operator. This goes through a real http.Server and a real WebSocket
 * client rather than calling the internal check directly, so a bug in HOW
 * attachShellSocket uses the identity it resolves - not just in the
 * resolution itself - would show up here too.
 *
 * ALLOWED_OPERATORS is set here, before the imports below, for a human
 * reading top to bottom - as in admin.integration.test.ts, it is
 * 05-auth/access.ts's own fresh-read-per-call design that actually makes
 * this safe, not the position of this line. OPERATOR_SHELL_ENABLED has no
 * such design - 01-config/env.ts reads it ONCE at module load - so forcing
 * it on for this file needs vi.resetModules() plus a dynamic re-import,
 * done once in beforeAll, rather than an env-var line of any kind.
 */
process.env.ALLOWED_OPERATORS = "shell-test-operator@example.test";

import { createServer } from "node:http";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import WebSocket from "ws";
import { hashPassword } from "../05-auth/password.js";
import { issueSession, SESSION_COOKIE } from "../05-auth/session.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

const OPERATOR_EMAIL = "shell-test-operator@example.test";
const OUTSIDER_EMAIL = "shell-test-outsider@example.test";

let server: Server;
let base: string;
let operatorId: number;
let outsiderId: number;
let freshPool: typeof import("../02-data/pool.js");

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

  // Force OPERATOR_SHELL_ENABLED on for a fresh module graph - see the file
  // header. freshPool is kept only so afterAll can close ITS pool too;
  // every query above and below this point uses the original, statically
  // imported one - both point at the same real database either way.
  process.env.ENABLE_OPERATOR_SHELL = "true";
  vi.resetModules();
  const { attachShellSocket } = await import("../08-app/shell-socket.js");
  freshPool = await import("../02-data/pool.js");

  server = createServer();
  attachShellSocket(server);
  server.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `ws://127.0.0.1:${(server.address() as AddressInfo).port}/api/shell`;
});

afterAll(async () => {
  if (!live) return;
  await new Promise<void>((r) => server.close(() => r()));
  await query("DELETE FROM analyst WHERE email_address LIKE '%@example.test'");
  await closeDatabase();
  await freshPool.closeDatabase();
});

function attempt(cookie?: string): Promise<{ open: boolean; status?: number }> {
  return new Promise((resolve) => {
    const ws = new WebSocket(base, {
      headers: cookie ? { Cookie: `${SESSION_COOKIE}=${cookie}` } : {},
    });
    ws.on("open", () => {
      resolve({ open: true });
      ws.close();
    });
    ws.on("unexpected-response", (_req, res) => {
      resolve({ open: false, status: res.statusCode });
      res.resume();
    });
    ws.on("error", () => {
      resolve({ open: false });
    });
  });
}

describeDb("/api/shell - operator shell upgrade authorization", () => {
  it("refuses an upgrade with no session at all", async () => {
    const result = await attempt();
    expect(result.open).toBe(false);
    expect(result.status).toBe(401);
  });

  it("refuses an authenticated account that is not an allowlisted operator", async () => {
    const { token } = await issueSession(outsiderId);
    const result = await attempt(token);
    expect(result.open).toBe(false);
    expect(result.status).toBe(401);
  });

  it("opens the socket for an allowlisted operator", async () => {
    const { token } = await issueSession(operatorId);
    const result = await attempt(token);
    expect(result.open).toBe(true);
  });
});
