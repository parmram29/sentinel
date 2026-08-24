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
  "PUBLIC_MODEL",
  "AUDIT_MODEL",
  "MODEL_LADDER",
] as const;

/** A valid Qwen-only environment, as the starting point for each case. */
function qwenOnly() {
  process.env.SUPABASE_URL = "https://x.supabase.co";
  process.env.SUPABASE_SERVICE_ROLE_KEY = "k";
  process.env.QWEN_API_KEY = "k";
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.PUBLIC_MODEL;
  delete process.env.AUDIT_MODEL;
  delete process.env.MODEL_LADDER;
}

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

describe("1.1 a model is only usable if ITS provider has a key", () => {
  // THE BUG THIS PINS DOWN
  //   PUBLIC_MODEL=claude-haiku-4-5 with AI_PROVIDER=qwen started cleanly,
  //   printed a banner containing both
  //       Model ladder : qwen-flash -> qwen-plus >20k    (correct)
  //       Demo model   : claude-haiku-4-5                (impossible)
  //   ...and then 404'd on every request, because DashScope was being asked
  //   for a Claude model. The ladder filters tiers it cannot serve; these two
  //   overrides bypassed that filter entirely.

  it("rejects a Claude PUBLIC_MODEL when only a Qwen key is set", () => {
    qwenOnly();
    process.env.PUBLIC_MODEL = "claude-haiku-4-5";

    const problems = environmentProblems();
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain("PUBLIC_MODEL");
    expect(problems[0]).toContain("claude-haiku-4-5");
    expect(problems[0]).toContain("ANTHROPIC_API_KEY");
  });

  it("rejects a Claude AUDIT_MODEL when only a Qwen key is set", () => {
    qwenOnly();
    process.env.AUDIT_MODEL = "claude-opus-4-6";
    expect(environmentProblems().join(" ")).toContain("AUDIT_MODEL");
  });

  it("reports BOTH when both are wrong - one run, every problem", () => {
    qwenOnly();
    process.env.PUBLIC_MODEL = "claude-haiku-4-5";
    process.env.AUDIT_MODEL = "claude-opus-4-6";
    // Fixing one setting only to be told about the next is a bad experience.
    expect(environmentProblems()).toHaveLength(2);
  });

  it("tells the operator what to DO about it", () => {
    qwenOnly();
    process.env.PUBLIC_MODEL = "claude-haiku-4-5";
    expect(environmentProblems()[0]).toMatch(/Leave PUBLIC_MODEL blank/);
  });

  it("accepts a Qwen model on a Qwen key", () => {
    qwenOnly();
    process.env.PUBLIC_MODEL = "qwen-flash";
    process.env.AUDIT_MODEL = "qwen-plus";
    expect(environmentProblems()).toEqual([]);
  });

  it("accepts a Claude model when the Anthropic key IS set", () => {
    qwenOnly();
    process.env.ANTHROPIC_API_KEY = "k";
    process.env.PUBLIC_MODEL = "claude-haiku-4-5";
    expect(environmentProblems()).toEqual([]);
  });

  it("blank means 'use the provider default' and is always fine", () => {
    qwenOnly();
    process.env.PUBLIC_MODEL = "";
    process.env.AUDIT_MODEL = "";
    expect(environmentProblems()).toEqual([]);
  });
});

describe("1.1 a ladder with no usable tier is not a ladder", () => {
  it("rejects a ladder whose every tier lacks a key", () => {
    qwenOnly();
    process.env.MODEL_LADDER = "claude-opus-4-6,claude-haiku-4-5";
    // Silently, this collapses to an empty ladder and one fallback model.
    expect(environmentProblems().join(" ")).toContain("MODEL_LADDER");
  });

  it("accepts a ladder with at least one usable tier", () => {
    qwenOnly();
    process.env.MODEL_LADDER = "qwen-flash,claude-opus-4-6";
    expect(environmentProblems()).toEqual([]);
  });

  it("accepts the default ladder", () => {
    qwenOnly();
    process.env.MODEL_LADDER = "qwen-flash,qwen-plus";
    expect(environmentProblems()).toEqual([]);
  });
});

describe("1.1 blank means ABSENT, not empty", () => {
  // THE BUG THIS PINS DOWN
  //   .env.example documents "leave blank to use the default". But
  //   `process.env.X ?? fallback` only falls back on undefined, and a blank
  //   line in .env produces "" - which is defined. So the DOCUMENTED way to
  //   use these settings was the way to break them:
  //
  //       PUBLIC_MODEL=        -> banner read "Demo model :" with nothing
  //                               after it, and audits asked for a model
  //                               named ""
  //       AUDIT_MAX_TOKENS=    -> Number("") === 0, a zero-token ceiling
  //       MONTHLY_BUDGET_USD=  -> a $0 budget, refusing every audit

  it("envStr treats blank and whitespace as absent", async () => {
    const { envStr } = await import("../01-config/env.js");
    process.env.__T = "";
    expect(envStr("__T", "fallback")).toBe("fallback");
    process.env.__T = "   ";
    expect(envStr("__T", "fallback")).toBe("fallback");
    delete process.env.__T;
    expect(envStr("__T", "fallback")).toBe("fallback");
    process.env.__T = "real";
    expect(envStr("__T", "fallback")).toBe("real");
    delete process.env.__T;
  });

  it("envNum treats blank as absent - Number('') is 0, which is a real value", async () => {
    const { envNum } = await import("../01-config/env.js");
    process.env.__N = "";
    expect(envNum("__N", 16_000)).toBe(16_000);
    process.env.__N = "8000";
    expect(envNum("__N", 16_000)).toBe(8_000);
    delete process.env.__N;
  });

  it("envNum rejects unparseable values rather than yielding NaN", async () => {
    // NaN silently poisons every comparison it touches: NaN > x is false,
    // NaN <= x is false. A budget of NaN would admit or refuse everything
    // depending on which way the comparison happened to be written.
    const { envNum } = await import("../01-config/env.js");
    process.env.__N = "not-a-number";
    expect(envNum("__N", 10)).toBe(10);
    delete process.env.__N;
  });

  it("envList drops blank entries", async () => {
    const { envList } = await import("../01-config/env.js");
    process.env.__L = "a, ,b,";
    expect(envList("__L", "")).toEqual(["a", "b"]);
    process.env.__L = "";
    expect(envList("__L", "x,y")).toEqual(["x", "y"]);
    delete process.env.__L;
  });

  it("a blank PUBLIC_MODEL is not a validation problem", () => {
    qwenOnly();
    process.env.PUBLIC_MODEL = "   ";
    expect(environmentProblems()).toEqual([]);
  });
});
