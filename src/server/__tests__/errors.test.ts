/**
 * Tests for provider error classification (server section 6.3).
 *
 * Two things are being pinned down here, and the second matters more:
 *
 *   1. that each failure is NAMED correctly, so an operator sees an
 *      instruction instead of "An internal error occurred"; and
 *   2. that only "request" is RECOVERABLE, so the JSON fallback never retries
 *      a wrong API key - which would double every failure's latency and cost.
 */
import { describe, expect, it } from "vitest";
import {
  RECOVERABLE,
  classifyAuditError,
  providerDetail,
  statusOf,
} from "../06-ai/errors.js";

/** Build an error shaped the way the OpenAI SDK actually throws them. */
const sdkError = (status: number, message: string) => ({
  status,
  error: { message },
  message: "Request failed",
});

describe("6.3 classifyAuditError", () => {
  it.each([
    [401, "Incorrect API key provided", "auth"],
    [403, "Unauthorized", "auth"],
    [404, "Model not exist: qwen-flash", "model"],
    [429, "Requests rate limit exceeded", "quota"],
    [400, "Input data may contain inappropriate content. data_inspection_failed", "moderation"],
    [400, "tools.0.function.parameters is not a supported schema", "request"],
  ])("classifies HTTP %i (%s) as %s", (status, message, kind) => {
    expect(classifyAuditError(sdkError(status, message), "qwen-flash").kind).toBe(kind);
  });

  it("classifies network failures without a status code", () => {
    expect(classifyAuditError(new Error("Connection error."), "qwen-flash").kind).toBe("network");
    expect(classifyAuditError(new Error("ECONNREFUSED"), "qwen-flash").kind).toBe("network");
    expect(classifyAuditError(new Error("fetch failed"), "qwen-flash").kind).toBe("network");
  });

  it("classifies truncation from its own message", () => {
    const err = new Error(
      "Report exceeded the 16,000 output token limit and was truncated. Raise AUDIT_MAX_TOKENS.",
    );
    expect(classifyAuditError(err, "qwen-plus").kind).toBe("truncated");
  });

  it("passes truncation through UNCHANGED - it is already actionable", () => {
    const text = "Report exceeded the 16,000 output token limit and was truncated.";
    expect(classifyAuditError(new Error(text), "qwen-plus").message).toBe(text);
  });

  it("falls back to unknown rather than guessing", () => {
    expect(classifyAuditError(new Error("something odd happened"), "qwen-flash").kind).toBe(
      "unknown",
    );
  });
});

describe("6.3 the messages are instructions, not restatements", () => {
  it("an auth failure on Qwen names the REGION, the usual real cause", () => {
    const { message } = classifyAuditError(sdkError(401, "Incorrect API key"), "qwen-flash");
    expect(message).toMatch(/region/i);
    expect(message).toMatch(/QWEN_BASE_URL/);
  });

  it("an auth failure on Anthropic does NOT mention Qwen's region rule", () => {
    const { message } = classifyAuditError(sdkError(401, "bad key"), "claude-opus-4-6");
    expect(message).toMatch(/ANTHROPIC_API_KEY/);
    expect(message).not.toMatch(/QWEN_BASE_URL/);
  });

  it("a model failure names the -us suffix rule and the model", () => {
    const { message } = classifyAuditError(sdkError(404, "Model not exist"), "qwen-plus");
    expect(message).toContain("qwen-plus");
    expect(message).toMatch(/-us/);
  });

  it("always quotes what the provider actually said", () => {
    const { message } = classifyAuditError(sdkError(429, "Throttling.RateQuota"), "qwen-flash");
    expect(message).toContain("Throttling.RateQuota");
  });
});

describe("6.3 what may be retried", () => {
  it("ONLY a rejected request shape is recoverable", () => {
    expect(RECOVERABLE).toEqual(["request"]);
  });

  it.each(["auth", "model", "quota", "moderation", "network", "truncated", "unknown"])(
    "does not retry %s - asking differently cannot fix it",
    (kind) => {
      expect(RECOVERABLE).not.toContain(kind);
    },
  );
});

describe("6.3 helpers", () => {
  it("statusOf reads every shape the SDKs use", () => {
    expect(statusOf({ status: 401 })).toBe(401);
    expect(statusOf({ statusCode: 404 })).toBe(404);
    expect(statusOf({ response: { status: 429 } })).toBe(429);
    expect(statusOf(new Error("x"))).toBeUndefined();
  });

  it("providerDetail prefers the provider's wording over the SDK's generic one", () => {
    expect(providerDetail({ error: { message: "real cause" }, message: "Request failed" })).toBe(
      "real cause",
    );
  });

  it("providerDetail collapses whitespace and caps length", () => {
    expect(providerDetail(new Error("a\n\n  b"))).toBe("a b");
    expect(providerDetail(new Error("x".repeat(500))).length).toBe(300);
  });
});
