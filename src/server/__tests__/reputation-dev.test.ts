/**
 * IP reputation - the development loopback exemption (3.1).
 *
 * WHY THESE CASES
 *   Under `npm run dev` a burst of "Audit all" tripped the rate limiter three
 *   times and auto-blocked 127.0.0.1 for an hour, locking the operator out of
 *   their own tool. The fix exempts loopback in development ONLY, so the tests
 *   state both halves of that promise: dev loopback is never barred, and the
 *   defence is untouched everywhere else - for a non-loopback address in dev,
 *   and for loopback outside dev (behind a misconfigured proxy every request can
 *   look like 127.0.0.1, so a blanket pass there would disarm the whole thing).
 *
 *   IS_DEVELOPMENT is read at import time, so each case sets NODE_ENV and loads
 *   a fresh copy of the module. DATABASE_URL is cleared so strikes take the
 *   synchronous in-memory path and the assertions do not race a write.
 */
import { afterEach, describe, expect, it, vi } from "vitest";

const savedEnv = process.env.NODE_ENV;
const savedDb = process.env.DATABASE_URL;

afterEach(() => {
  process.env.NODE_ENV = savedEnv;
  if (savedDb === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = savedDb;
  vi.resetModules();
});

async function loadAs(nodeEnv: string) {
  process.env.NODE_ENV = nodeEnv;
  delete process.env.DATABASE_URL;
  vi.resetModules();
  return import("../03-security/reputation.js");
}

describe("3.1 reputation: development loopback exemption", () => {
  it("never blocks loopback under npm run dev, however many strikes", async () => {
    const r = await loadAs("development");
    for (let i = 0; i < 5; i++) r.strike("127.0.0.1", "RateLimit exceeded", `r${i}`);
    expect(await r.isBlocked("127.0.0.1")).toBe(false);

    // A direct block (the no-second-opinion path) is skipped too, in every
    // loopback spelling the socket can report.
    r.blockIP("::1", "honeypot", "r9");
    r.blockIP("::ffff:127.0.0.1", "honeypot", "r10");
    expect(await r.isBlocked("::1")).toBe(false);
    expect(await r.isBlocked("::ffff:127.0.0.1")).toBe(false);
  });

  it("still blocks a non-loopback address in development", async () => {
    const r = await loadAs("development");
    for (let i = 0; i < 3; i++) r.strike("203.0.113.9", "RateLimit exceeded", `r${i}`);
    expect(await r.isBlocked("203.0.113.9")).toBe(true);
  });

  it("still blocks loopback outside development (tests and production)", async () => {
    for (const env of ["test", "production"]) {
      const r = await loadAs(env);
      for (let i = 0; i < 3; i++) r.strike("127.0.0.1", "RateLimit exceeded", `${env}${i}`);
      expect(await r.isBlocked("127.0.0.1")).toBe(true);
    }
  });
});
