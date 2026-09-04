/**
 * Tests for the health endpoint (server section 7.11) and, more importantly,
 * for WHERE it is mounted in the middleware stack (8.1).
 *
 * THE FAILURE THESE EXIST TO PREVENT
 *   A container healthcheck is the most repetitive caller the server ever
 *   has. Mount it behind the IP controls and this happens:
 *
 *       Docker polls /health every 10s from one address
 *         -> the rate limiter counts it like any other caller
 *         -> the reputation system takes strikes and blocks the address
 *         -> /health starts returning 403
 *         -> Docker declares the container unhealthy and RESTARTS it
 *         -> the new container is polled, and it happens again
 *
 *   A healthy server restart-loops for ever, with every component doing
 *   exactly what it was asked to do. The last test in this file is the one
 *   that catches somebody moving the route.
 *
 *   The liveness/readiness split matters for the same reason: a database
 *   outage must not make Docker restart the app, because restarting the app
 *   does not bring the database back.
 */
import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";

/** Collects what the route sent, without needing a real Express response. */
function capture() {
  const out: { status?: number; body?: unknown } = {};
  const res = {
    status(code: number) {
      out.status = code;
      return this;
    },
    json(body: unknown) {
      out.body = body;
      return this;
    },
  } as any;
  return { out, res };
}

describe("7.11 liveness", () => {
  beforeEach(() => vi.resetModules());
  afterEach(() => vi.restoreAllMocks());

  it("answers 200 without touching the database at all", async () => {
    const query = vi.fn();
    vi.doMock("../02-data/pool.js", () => ({ hasDatabase: () => true, query }));

    const { healthRoute } = await import("../07-routes/health.js");
    const { out, res } = capture();
    await healthRoute({ query: { probe: "live" } } as any, res);

    expect(out.status).toBe(200);
    expect(out.body).toEqual({ status: "ok" });

    // The whole point. If liveness queried the database, a database outage
    // would restart the container - which fixes nothing and loses the
    // in-flight work the drain in 8.4 exists to protect.
    expect(query).not.toHaveBeenCalled();
  });
});

describe("7.11 readiness", () => {
  beforeEach(() => vi.resetModules());
  afterEach(() => vi.restoreAllMocks());

  it("is 200 when the database answers", async () => {
    vi.doMock("../02-data/pool.js", () => ({
      hasDatabase: () => true,
      query: vi.fn().mockResolvedValue({ rows: [{ "?column?": 1 }] }),
    }));

    const { healthRoute } = await import("../07-routes/health.js");
    const { out, res } = capture();
    await healthRoute({ query: {} } as any, res);

    expect(out.status).toBe(200);
    expect(out.body).toEqual({ status: "ok", database: "up" });
  });

  it("is 503 when the database throws", async () => {
    vi.doMock("../02-data/pool.js", () => ({
      hasDatabase: () => true,
      query: vi.fn().mockRejectedValue(new Error("connection refused")),
    }));

    const { healthRoute } = await import("../07-routes/health.js");
    const { out, res } = capture();
    await healthRoute({ query: {} } as any, res);

    expect(out.status).toBe(503);
    expect(out.body).toEqual({ status: "degraded", database: "down" });
  });

  it("is 200 with no database configured, because that is a valid deployment", async () => {
    // Phase 1 was careful to keep the in-memory mode working. Treating an
    // absent DATABASE_URL as a failure would mark a deliberately configured
    // server permanently unready.
    vi.doMock("../02-data/pool.js", () => ({
      hasDatabase: () => false,
      query: vi.fn(),
    }));

    const { healthRoute } = await import("../07-routes/health.js");
    const { out, res } = capture();
    await healthRoute({ query: {} } as any, res);

    expect(out.status).toBe(200);
    expect(out.body).toEqual({ status: "ok", database: "not_configured" });
  });

  it("never leaks the database error text to an unauthenticated caller", async () => {
    // An error string from the driver reports its version, the schema name and
    // frequently the username, to anybody who can reach the port.
    vi.doMock("../02-data/pool.js", () => ({
      hasDatabase: () => true,
      query: vi
        .fn()
        .mockRejectedValue(
          new Error('role "sentinel" does not exist at 10.0.0.5:5432'),
        ),
    }));

    const { healthRoute } = await import("../07-routes/health.js");
    const { out, res } = capture();
    await healthRoute({ query: {} } as any, res);

    expect(JSON.stringify(out.body)).not.toMatch(/sentinel|10\.0\.0\.5|role/);
  });

  it("reports a hung database as down rather than hanging with it", async () => {
    vi.useFakeTimers();
    vi.doMock("../02-data/pool.js", () => ({
      hasDatabase: () => true,
      // Never settles - the shape of a database that is reachable but wedged.
      query: vi.fn().mockReturnValue(new Promise(() => {})),
    }));

    const { healthRoute } = await import("../07-routes/health.js");
    const { out, res } = capture();
    const done = healthRoute({ query: {} } as any, res);

    await vi.advanceTimersByTimeAsync(2_500);
    await done;

    expect(out.status).toBe(503);
    expect(out.body).toEqual({ status: "degraded", database: "down" });
    vi.useRealTimers();
  });
});

describe("8.1 /health is mounted ABOVE the IP controls", () => {
  it("registers the route before ipGuard, uaGuard and the honeypot", async () => {
    // Read the assembly as text rather than booting it. Booting would need a
    // database, a provider and a Vite server; the property being checked is
    // purely about ORDER, and order is visible in the source.
    const { readFile } = await import("node:fs/promises");
    const src = await readFile(
      new URL("../08-app/create-app.ts", import.meta.url),
      "utf8",
    );

    const health = src.indexOf('app.get("/health"');
    const ipGuard = src.indexOf("app.use(ipGuard)");
    const uaGuard = src.indexOf("app.use(uaGuard)");
    const honeypot = src.indexOf("app.use(honeypotTrap)");

    expect(health).toBeGreaterThan(-1);
    expect(ipGuard).toBeGreaterThan(-1);

    // If this fails, somebody moved /health below the guards and a blocked
    // address - which the reputation system will eventually produce all on
    // its own - now restart-loops the container. Read 7.11 before "fixing"
    // the test.
    expect(health).toBeLessThan(ipGuard);
    expect(health).toBeLessThan(uaGuard);
    expect(health).toBeLessThan(honeypot);
  });
});
