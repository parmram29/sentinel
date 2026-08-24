/**
 * Tests for startup validation (server section 1.1).
 *
 * These exist because of a bug the test suite itself found on its first run.
 *
 * Validation used to happen - and call process.exit(1) - the instant
 * 01-config/env.ts was imported. That made every module untestable: importing
 * anything, however pure, transitively reached it and killed the test process.
 *
 * Moving validation into an explicit function then caused a SECOND bug: the
 * Supabase client was still constructed at import time, so a missing
 * SUPABASE_URL threw `supabaseUrl is required.` from inside a library BEFORE
 * the actionable message could print - the exact confusing failure validation
 * exists to prevent.
 *
 * Both are now fixed, and both are pinned here. The general rule they teach:
 * IMPORTING A MODULE MUST NOT DO ANYTHING. Read configuration at import time;
 * act on it only when someone asks.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { environmentProblems } from "../01-config/env.js";

const KEYS = [
  "SUPABASE_URL",
  "SUPABASE_SERVICE_ROLE_KEY",
  "QWEN_API_KEY",
  "ANTHROPIC_API_KEY",
] as const;

let saved: Record<string, string | undefined>;

beforeEach(() => {
  saved = Object.fromEntries(KEYS.map((k) => [k, process.env[k]]));
});

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k]!;
  }
});

describe("1.1 environmentProblems", () => {
  it("is PURE - it reports problems, it does not exit", () => {
    // The whole point. If this ever calls process.exit again, every other test
    // file in this suite stops working.
    delete process.env.SUPABASE_URL;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    expect(() => environmentProblems()).not.toThrow();
    expect(Array.isArray(environmentProblems())).toBe(true);
  });

  it("names every missing required variable in one message", () => {
    delete process.env.SUPABASE_URL;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    const problems = environmentProblems().join(" ");
    expect(problems).toContain("SUPABASE_URL");
    expect(problems).toContain("SUPABASE_SERVICE_ROLE_KEY");
  });

  it("tells the operator what to DO, not just what is wrong", () => {
    delete process.env.SUPABASE_URL;
    // An error message's job is to name the thing you should change.
    expect(environmentProblems().join(" ")).toMatch(/\.env\.example/);
  });

  it("requires ONE provider key, not a specific one", () => {
    process.env.SUPABASE_URL = "https://x.supabase.co";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "k";

    process.env.QWEN_API_KEY = "k";
    delete process.env.ANTHROPIC_API_KEY;
    expect(environmentProblems()).toEqual([]);

    delete process.env.QWEN_API_KEY;
    process.env.ANTHROPIC_API_KEY = "k";
    expect(environmentProblems()).toEqual([]);
  });

  it("refuses when NEITHER provider key is set", () => {
    process.env.SUPABASE_URL = "https://x.supabase.co";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "k";
    delete process.env.QWEN_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;

    expect(environmentProblems().join(" ")).toMatch(/QWEN_API_KEY or ANTHROPIC_API_KEY/);
  });

  it("returns an empty list when the environment is fine", () => {
    process.env.SUPABASE_URL = "https://x.supabase.co";
    process.env.SUPABASE_SERVICE_ROLE_KEY = "k";
    process.env.QWEN_API_KEY = "k";
    expect(environmentProblems()).toEqual([]);
  });
});

describe("1.1 importing must have no side effects", () => {
  it("importing a pure security module does not need any configuration", async () => {
    // If any of these transitively trigger validation, construct a client, or
    // read a required variable at import time, this import throws or exits.
    delete process.env.SUPABASE_URL;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;

    await expect(import("../03-security/ssrf.js")).resolves.toBeDefined();
    await expect(import("../03-security/commands.js")).resolves.toBeDefined();
    await expect(import("../03-security/threats.js")).resolves.toBeDefined();
    await expect(import("../06-ai/errors.js")).resolves.toBeDefined();
  });

  it("importing the auth module does not build a Supabase client", async () => {
    // THE REGRESSION: createClient used to run here and throw
    // "supabaseUrl is required." before validation could print anything useful.
    delete process.env.SUPABASE_URL;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;

    await expect(import("../05-auth/supabase.js")).resolves.toBeDefined();
  });
});
