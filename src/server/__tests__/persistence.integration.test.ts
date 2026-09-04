/**
 * Integration tests for the state that used to live in memory.
 *
 * Needs a real database; skipped when DATABASE_URL is unset, so CI stays green
 * without credentials.
 *
 * WHAT THESE ARE REALLY TESTING
 *   Five modules carried a SCALE note saying their state was per-process and
 *   lost on restart. These prove those notes are no longer true: the state
 *   survives clearing every in-memory structure, which is what a restart is.
 */
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import type { AddressInfo } from "node:net";
import { clearSinks, registerSink, siem } from "../02-observability/siem.js";
import { guardEventSink, recentGuardEvents } from "../02-data/guard-event.js";
import {
  blockedCount,
  isBlocked,
  resetLocalReputation,
  strike,
} from "../03-security/reputation.js";
import { rateLimit, sweepThrottleBuckets } from "../04-http/rate-limit.js";
import { attachRequestId } from "../04-http/request.js";
import { closeDatabase, hasDatabase, query } from "../02-data/pool.js";

const live = hasDatabase();
const describeDb = live ? describe : describe.skip;

/** Wait for fire-and-forget writes. siem() and strike() return before writing. */
const settle = () => new Promise((r) => setTimeout(r, 300));

beforeEach(async () => {
  if (!live) return;
  clearSinks();
  resetLocalReputation();
  await query("DELETE FROM guard_event");
  await query("DELETE FROM origin_reputation");
  await query("DELETE FROM throttle_bucket");
});

afterAll(async () => {
  if (!live) return;
  clearSinks();
  await closeDatabase();
});

describeDb("2.1 + 2.4 security events survive a restart", () => {
  it("records an event durably once the sink is registered", async () => {
    registerSink(guardEventSink);
    siem("CRITICAL", "IP_BLOCKED", "203.0.113.9", "rid-1", { reason: "honeypot" });
    await settle();

    const rows = await recentGuardEvents(10);
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("CRITICAL");
    expect(rows[0].details).toEqual({ reason: "honeypot" });
  });

  it("records nothing when no sink is registered - the seam holds", async () => {
    siem("HIGH", "STRIKE", "203.0.113.9", "rid-2");
    await settle();
    expect(await recentGuardEvents(10)).toHaveLength(0);
  });

  it("filters by gravity", async () => {
    registerSink(guardEventSink);
    siem("CRITICAL", "A", "203.0.113.1", "r");
    siem("INFO", "B", "203.0.113.2", "r");
    await settle();

    expect(await recentGuardEvents(10, "CRITICAL")).toHaveLength(1);
    expect(await recentGuardEvents(10)).toHaveLength(2);
  });

  it("stores an absent address as NULL rather than the string 'unknown'", async () => {
    // inet has no representation for "no address". Writing a placeholder
    // would either fail the insert or record a fake address that someone
    // later investigates.
    registerSink(guardEventSink);
    siem("INFO", "STARTUP", "unknown", "rid-3");
    await settle();

    const raw = await query<{ origin_address: string | null }>(
      "SELECT origin_address FROM guard_event",
    );
    expect(raw[0].origin_address).toBeNull();
  });

  it("a failing sink does not take down the caller", async () => {
    registerSink(() => {
      throw new Error("sink is broken");
    });
    registerSink(guardEventSink);

    // If siem() propagated this, every security check that logs would fail.
    expect(() => siem("INFO", "STILL_FINE", "203.0.113.5", "r")).not.toThrow();
    await settle();
    expect(await recentGuardEvents(10)).toHaveLength(1);
  });
});

describeDb("3.1 blocks survive a restart", () => {
  it("blocks on the third strike and not before", async () => {
    const ip = "198.51.100.7";
    strike(ip, "bad token", "r1");
    await settle();
    expect(await isBlocked(ip)).toBe(false);

    strike(ip, "bad token", "r2");
    await settle();
    expect(await isBlocked(ip)).toBe(false);

    strike(ip, "bad token", "r3");
    await settle();
    expect(await isBlocked(ip)).toBe(true);
  });

  it("STAYS blocked after every in-memory structure is cleared", async () => {
    // THE POINT OF THE WHOLE CHANGE. Clearing the maps is what a restart
    // does. Before this, the answer here was false and an attacker was
    // welcome again the moment a deploy finished.
    const ip = "198.51.100.8";
    for (let i = 0; i < 3; i++) strike(ip, "probing", `r${i}`);
    await settle();
    expect(await isBlocked(ip)).toBe(true);

    resetLocalReputation();

    expect(await isBlocked(ip)).toBe(true);
    expect(await blockedCount()).toBe(1);
  });

  it("does not block an address that has done nothing", async () => {
    expect(await isBlocked("192.0.2.1")).toBe(false);
  });

  it("counts strikes atomically under a burst", async () => {
    // Read-then-write would let simultaneous strikes overwrite each other,
    // and an address earning its third would sit at two for ever.
    const ip = "198.51.100.9";
    for (let i = 0; i < 5; i++) strike(ip, "burst", `r${i}`);
    await settle();

    const rows = await query<{ strike_count: number; barred_until: Date | null }>(
      "SELECT strike_count, barred_until FROM origin_reputation WHERE origin_address = $1",
      [ip],
    );
    // Blocking resets the counter to 0, so reaching the block at all is the
    // proof that every strike was counted rather than lost.
    expect(rows[0].barred_until).not.toBeNull();
  });
});

describeDb("4.3 the throttle limit is the limit, whatever is running", () => {
  async function serve(max: number, windowMs: number) {
    const app = express();
    app.use(attachRequestId);
    app.get("/limited", rateLimit(max, windowMs), (_q, res) => res.json({ ok: true }));
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    return {
      base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
      close: () => new Promise<void>((r) => server.close(() => r())),
    };
  }

  it("admits exactly the limit when the whole burst arrives at once", async () => {
    const s = await serve(5, 60_000);
    try {
      const codes = await Promise.all(
        Array.from({ length: 12 }, () =>
          fetch(`${s.base}/limited`).then((r) => r.status),
        ),
      );
      expect(codes.filter((c) => c === 200)).toHaveLength(5);
      expect(codes.filter((c) => c === 429)).toHaveLength(7);
    } finally {
      await s.close();
    }
  });

  it("sets Retry-After so a caller knows when to come back", async () => {
    const s = await serve(1, 60_000);
    try {
      await fetch(`${s.base}/limited`);
      const res = await fetch(`${s.base}/limited`);
      expect(res.status).toBe(429);
      expect(Number(res.headers.get("retry-after"))).toBeGreaterThan(0);
    } finally {
      await s.close();
    }
  });

  it("keeps the count in the database, not in the process", async () => {
    const s = await serve(3, 60_000);
    try {
      await fetch(`${s.base}/limited`);
      await fetch(`${s.base}/limited`);
      const rows = await query<{ bucket_key: string; hit_count: number }>(
        "SELECT bucket_key, hit_count FROM throttle_bucket",
      );
      expect(rows).toHaveLength(1);
      expect(rows[0].hit_count).toBe(2);
      // address : route : window start
      expect(rows[0].bucket_key.split(":").length).toBeGreaterThanOrEqual(3);
    } finally {
      await s.close();
    }
  });

  it("counts routes separately", async () => {
    const app = express();
    app.use(attachRequestId);
    app.get("/a", rateLimit(2, 60_000), (_q, res) => res.json({ ok: true }));
    app.get("/b", rateLimit(2, 60_000), (_q, res) => res.json({ ok: true }));
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    try {
      await fetch(`${base}/a`);
      await fetch(`${base}/a`);
      // /a is spent; /b must be untouched, or one busy endpoint would
      // silently throttle every other endpoint in the service.
      expect((await fetch(`${base}/a`)).status).toBe(429);
      expect((await fetch(`${base}/b`)).status).toBe(200);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("sweeps expired buckets", async () => {
    const s = await serve(5, 60_000);
    try {
      await fetch(`${s.base}/limited`);
      await query("UPDATE throttle_bucket SET window_ends_at = now() - interval '1 hour'");
      expect(await sweepThrottleBuckets()).toBe(1);
      expect(await sweepThrottleBuckets()).toBe(0);
    } finally {
      await s.close();
    }
  });
});
