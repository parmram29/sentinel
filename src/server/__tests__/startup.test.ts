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
  "QWEN_API_KEY",
  "ANTHROPIC_API_KEY",
  "PUBLIC_MODEL",
  "AUDIT_MODEL",
  "MODEL_LADDER",
] as const;

/** A valid Qwen-only environment, as the starting point for each case. */
function qwenOnly() {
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
    expect(() => environmentProblems()).not.toThrow();
    expect(Array.isArray(environmentProblems())).toBe(true);
  });

  it("demands nothing unconditionally - Supabase is gone entirely", () => {
    // Authentication is argon2id plus a sessions table this project owns, so
    // no third-party service is part of starting up any more.
    for (const k of KEYS) delete process.env[k];
    expect(environmentProblems()).toEqual([]);
  });

  it("starts without any provider key at all", () => {
    // This USED to be fatal. It stopped making sense once authentication,
    // history, budgets, tokens and the event log all worked without ever
    // contacting a model provider - refusing to boot punished the operator
    // for a capability most requests never touch, and blocked development
    // entirely while a key was being rotated.
    //
    // Audits now refuse at CALL time, naming the missing variable.
    //
    // Clears all of KEYS, not just the two provider keys - a real .env
    // (as opposed to this suite's own sandbox, which never has one) can
    // set PUBLIC_MODEL/AUDIT_MODEL/MODEL_LADDER to something that only a
    // specific provider serves, and this test's premise is "no provider
    // key AND nothing that demands one", not just the former.
    for (const k of KEYS) delete process.env[k];
    expect(environmentProblems()).toEqual([]);
  });

  it("accepts either provider key", () => {
    // qwenOnly() clears PUBLIC_MODEL/AUDIT_MODEL/MODEL_LADDER too, same
    // reasoning as above - without it, a real .env's own model settings
    // can outlive the provider-key swap below and fail this on a real
    // machine while always passing in a bare sandbox.
    qwenOnly();
    expect(environmentProblems()).toEqual([]);

    delete process.env.QWEN_API_KEY;
    process.env.ANTHROPIC_API_KEY = "k";
    expect(environmentProblems()).toEqual([]);
  });

  it("hasAnyProviderKey reports whether audits are possible", async () => {
    const { hasAnyProviderKey } = await import("../01-config/env.js");
    delete process.env.QWEN_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;
    expect(hasAnyProviderKey()).toBe(false);

    process.env.QWEN_API_KEY = "k";
    expect(hasAnyProviderKey()).toBe(true);
  });
});

describe("1.1 importing must have no side effects", () => {
  it("importing a pure security module does not need any configuration", async () => {
    // If any of these transitively trigger validation, construct a client, or
    // read a required variable at import time, this import throws or exits.
    await expect(import("../03-security/ssrf.js")).resolves.toBeDefined();
    await expect(import("../03-security/commands.js")).resolves.toBeDefined();
    await expect(import("../03-security/threats.js")).resolves.toBeDefined();
    await expect(import("../06-ai/errors.js")).resolves.toBeDefined();
  });

  it("importing the auth modules builds no client and reads no configuration", async () => {
    // THE ORIGINAL REGRESSION: createClient used to run at import and throw
    // "supabaseUrl is required." before validation could print anything
    // useful. Supabase is gone, but the RULE it taught is what is pinned
    // here - importing a module must not do anything.
    await expect(import("../05-auth/password.js")).resolves.toBeDefined();
    await expect(import("../05-auth/session.js")).resolves.toBeDefined();
    await expect(import("../05-auth/token.js")).resolves.toBeDefined();
  });

  it("the provider clients are built lazily, not at import", async () => {
    // Found by an end-to-end test that set QWEN_BASE_URL to a mock and got a
    // 403 from the real Alibaba endpoint, because the client had been built
    // when the module first loaded.
    delete process.env.QWEN_API_KEY;
    const providers = await import("../06-ai/providers.js");
    providers.resetProviders();
    expect(providers.qwenClient()).toBeNull();

    process.env.QWEN_API_KEY = "set-after-import";
    expect(providers.qwenClient()).not.toBeNull();
    providers.resetProviders();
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

/**
 * Serving a model that is not Qwen from the Qwen-shaped path.
 *
 * Alibaba Model Studio hosts DeepSeek from the same endpoint, with the same
 * key, as Qwen. Switching AUDIT_MODEL to a deepseek name is therefore correct
 * in every way a person can see - and it used to fail with "No
 * ANTHROPIC_API_KEY configured", because dispatch fell through to Anthropic
 * on any name not starting with "qwen".
 */
describe("1.1 dispatch is by name, and the name list is not just qwen", () => {
  it("sends a deepseek model to the OpenAI-compatible client", async () => {
    const { providerFor } = await import("../01-config/env.js");
    expect(providerFor("deepseek-v3")).toBe("qwen");
    expect(providerFor("deepseek-r1")).toBe("qwen");
  });

  it("still sends an Anthropic model to Anthropic", async () => {
    const { providerFor } = await import("../01-config/env.js");
    expect(providerFor("claude-opus-4-6")).toBe("anthropic");
    expect(providerFor("claude-haiku-4-5")).toBe("anthropic");
  });

  it("still sends qwen to the OpenAI-compatible client", async () => {
    const { providerFor } = await import("../01-config/env.js");
    expect(providerFor("qwen-plus")).toBe("qwen");
  });
});

describe("1.3 the region suffix belongs to qwen names, not to the provider", () => {
  it("does not append -us to a deepseek model on the US endpoint", async () => {
    // "-us" is how Alibaba spells ITS OWN model names. Applying it by
    // provider rather than by name would turn a working deepseek-v3 into a
    // deepseek-v3-us that resolves nowhere - a failure that only appears in
    // one region, which is the worst kind to debug.
    process.env.QWEN_BASE_URL = "https://dashscope-us.aliyuncs.com/compatible-mode/v1";
    const { withRegion } = await import("../01-config/models.js");

    expect(withRegion("deepseek-v3")).toBe("deepseek-v3");
    expect(withRegion("qwen-plus")).toBe("qwen-plus-us");
  });

  it("appends nothing on the international endpoint", async () => {
    process.env.QWEN_BASE_URL = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1";
    const { withRegion } = await import("../01-config/models.js");

    expect(withRegion("deepseek-v3")).toBe("deepseek-v3");
    expect(withRegion("qwen-plus")).toBe("qwen-plus");
  });
});

describe("1.3 the pricing table errs high, never low", () => {
  it("prices the DeepSeek models the account can reach", async () => {
    const { PRICING } = await import("../01-config/models.js");
    expect(PRICING["deepseek-v4-pro"]).toBeDefined();
    expect(PRICING["deepseek-v4-flash"]).toBeDefined();
  });

  it("never prices a dated snapshot below its floating name", async () => {
    // THE INVARIANT, NOT A STYLE RULE.
    //   The dated snapshots moved to peak/off-peak pricing and the peak rate
    //   could not be confirmed first-hand, so they are priced at double the
    //   base. That looks like a mistake to anyone tidying up, and lowering it
    //   would break the one promise this table makes: it may over-charge, and
    //   it may never UNDER-charge.
    //
    //   Under-charging spends real money past a ceiling somebody was told
    //   would hold. Over-charging refuses an audit early, which is visible
    //   and recoverable. Those costs are not symmetric.
    const { PRICING } = await import("../01-config/models.js");
    for (const [dated, floating] of [
      ["deepseek-v4-pro-0813", "deepseek-v4-pro"],
      ["deepseek-v4-flash-0731", "deepseek-v4-flash"],
    ] as const) {
      expect(PRICING[dated].input).toBeGreaterThanOrEqual(PRICING[floating].input);
      expect(PRICING[dated].output).toBeGreaterThanOrEqual(PRICING[floating].output);
    }
  });

  it("leaves an unconfirmed model out rather than inventing a rate", async () => {
    // deepseek-v3.2 is callable and unpriced on purpose. The fallback
    // over-charges loudly and the banner names it; a fabricated rate would
    // be silently wrong in whichever direction it landed.
    const { PRICING, FALLBACK_RATE, rateFor } = await import("../01-config/models.js");
    expect("deepseek-v3.2" in PRICING).toBe(false);
    expect(rateFor("deepseek-v3.2")).toEqual(FALLBACK_RATE);
  });

  it("keeps the fallback above every tabulated rate", async () => {
    // The fallback is only safe while it is the most expensive line here. A
    // cheaper one added above it would make unknown models under-charge.
    const { PRICING, FALLBACK_RATE } = await import("../01-config/models.js");
    for (const [name, rate] of Object.entries(PRICING)) {
      expect(rate.input, `${name} input`).toBeLessThanOrEqual(FALLBACK_RATE.input);
      expect(rate.output, `${name} output`).toBeLessThanOrEqual(FALLBACK_RATE.output);
    }
  });
});
