/**
 * Integration test for the event read path (7.16) - queryEvents, eventByRef,
 * and the two routes built on them.
 *
 * Needs a real database; skipped when DATABASE_URL is unset.
 *
 * Seeds through ingestEvents rather than a raw INSERT, so these tests also
 * prove the write path and the read path agree on what a row looks like -
 * the thing event-ingest.test.ts's own header comment says an integration
 * test should cover, which did not exist until this file.
 */
process.env.ALLOWED_OPERATORS = "evlog-test-operator@example.test";

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { ingestEvents, queryEvents, eventByRef } from "../03-ingest/event.js";
import { hashPassword } from "../05-auth/password.js";
import { issueSession, SESSION_COOKIE } from "../05-auth/session.js";
import { requireOperator } from "../05-auth/access.js";
import { eventLogRoute, eventLogItemRoute } from "../07-routes/event-log.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

const SOURCE = "event-log-test-source";

function ago(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString();
}

const SEED = [
  {
    occurredAt: ago(30),
    sourceType: "linux-auth",
    sourceName: SOURCE,
    class: "authentication",
    activity: "failed-login",
    actor: "root",
    srcIp: "203.0.113.7",
    outcome: "failure",
    severity: 1,
    message: "Failed password for root from 203.0.113.7",
  },
  {
    occurredAt: ago(20),
    sourceType: "linux-auth",
    sourceName: SOURCE,
    class: "authentication",
    activity: "accepted-login",
    actor: "mark",
    srcIp: "198.51.100.9",
    outcome: "success",
    severity: 4,
    message: "Accepted password for mark from 198.51.100.9",
  },
  {
    occurredAt: ago(10),
    sourceType: "nginx",
    sourceName: SOURCE,
    class: "network",
    activity: "http-request",
    actor: null,
    srcIp: "203.0.113.7",
    outcome: "success",
    severity: 4,
    message: "GET /admin 403 from 203.0.113.7",
  },
];

describeDb("7.16 event read path", () => {
  beforeAll(async () => {
    await query("DELETE FROM event WHERE source_name = $1", [SOURCE]);
    const result = await ingestEvents(SEED);
    expect(result.accepted).toBe(SEED.length);
    expect(result.rejected).toEqual([]);
  });

  afterAll(async () => {
    await query("DELETE FROM event WHERE source_name = $1", [SOURCE]);
  });

  it("lists seeded events newest first", async () => {
    const page = await queryEvents({ limit: 50, offset: 0, srcIp: undefined });
    const ours = page.items.filter((e) => e.sourceName === SOURCE);
    expect(ours).toHaveLength(3);
    expect(ours[0].activity).toBe("http-request");
    expect(ours[2].activity).toBe("failed-login");
  });

  it("filters by class", async () => {
    const page = await queryEvents({ limit: 50, offset: 0, eventClass: "network" });
    const ours = page.items.filter((e) => e.sourceName === SOURCE);
    expect(ours).toHaveLength(1);
    expect(ours[0].activity).toBe("http-request");
  });

  it("filters by actor - the entity-pivot axis", async () => {
    const page = await queryEvents({ limit: 50, offset: 0, actor: "root" });
    const ours = page.items.filter((e) => e.sourceName === SOURCE);
    expect(ours).toHaveLength(1);
    expect(ours[0].activity).toBe("failed-login");
  });

  it("filters by srcIp - the other entity-pivot axis", async () => {
    const page = await queryEvents({ limit: 50, offset: 0, srcIp: "203.0.113.7" });
    const ours = page.items.filter((e) => e.sourceName === SOURCE);
    expect(ours).toHaveLength(2);
  });

  it("full-text searches the message", async () => {
    const page = await queryEvents({ limit: 50, offset: 0, q: "Failed password" });
    const ours = page.items.filter((e) => e.sourceName === SOURCE);
    expect(ours).toHaveLength(1);
    expect(ours[0].actor).toBe("root");
  });

  it("paginates with an accurate total", async () => {
    const page = await queryEvents({ limit: 1, offset: 0, srcIp: "203.0.113.7" });
    expect(page.items).toHaveLength(1);
    expect(page.total).toBeGreaterThanOrEqual(2);
  });

  it("fetches one event by ref, including raw", async () => {
    const list = await queryEvents({ limit: 1, offset: 0, actor: "mark" });
    const ref = list.items[0].ref;

    const found = await eventByRef(ref);
    expect(found?.actor).toBe("mark");
    expect(found?.raw).toBeTypeOf("object");
  });

  it("returns null for a well-formed but nonexistent ref", async () => {
    expect(await eventByRef("00000000-0000-0000-0000-000000000000")).toBeNull();
  });

  it("returns null rather than erroring on a malformed ref", async () => {
    expect(await eventByRef("'; DROP TABLE event; --")).toBeNull();
  });
});

describeDb("7.16 event log routes", () => {
  let server: Server;
  let base: string;
  let operatorId: number;

  beforeAll(async () => {
    await query("DELETE FROM analyst WHERE email_address = 'evlog-test-operator@example.test'");
    const hash = await hashPassword("a-long-enough-passphrase");
    const rows = await query<{ analyst_id: string }>(
      `INSERT INTO analyst (email_address, secret_digest, duty)
       VALUES ('evlog-test-operator@example.test', $1, 'operator')
       RETURNING analyst_id`,
      [hash],
    );
    operatorId = Number(rows[0].analyst_id);

    const app = express();
    app.get("/api/events/log", requireOperator, eventLogRoute);
    app.get("/api/events/log/:ref", requireOperator, eventLogItemRoute);

    server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    await query("DELETE FROM analyst WHERE email_address = 'evlog-test-operator@example.test'");
    await closeDatabase();
  });

  it("refuses an unauthenticated request", async () => {
    const res = await fetch(`${base}/api/events/log`);
    expect(res.status).toBe(401);
  });

  it("serves the log to an operator, with the known class list attached", async () => {
    const { token } = await issueSession(operatorId);
    const res = await fetch(`${base}/api/events/log`, {
      headers: { Cookie: `${SESSION_COOKIE}=${token}` },
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(Array.isArray(body.items)).toBe(true);
    expect(body.classes).toContain("authentication");
  });
});
