/**
 * Tests for the cost layer: the estimator, the ladder, and the governor.
 *
 * These are the algorithms the whole budget story rests on, so they are tested
 * at their BOUNDARIES rather than in the middle. A ladder that switches at
 * 20,001 instead of 20,000 would never be noticed by a test that only checks
 * 5,000 and 50,000.
 */
import { describe, expect, it } from "vitest";
import {
  CHARS_PER_TOKEN,
  actualCost,
  estimateCost,
  estimateInputTokens,
  formatTokens,
  formatUsd,
} from "../../lib/estimate.js";

const FLASH = { input: 0.05, output: 0.4 };
const PLUS = { input: 0.4, output: 1.2 };
const OPUS = { input: 5, output: 25 };

describe("estimateInputTokens", () => {
  it("uses the shared characters-per-token ratio", () => {
    expect(estimateInputTokens(3500)).toBe(Math.ceil(3500 / CHARS_PER_TOKEN));
  });

  it("rounds UP, never down", () => {
    // Rounding down would under-count tokens, which under-counts cost, which
    // overshoots a budget. When forced to be wrong, be wrong expensively.
    expect(estimateInputTokens(1)).toBe(1);
    expect(estimateInputTokens(4)).toBe(2);
  });

  it("handles zero", () => {
    expect(estimateInputTokens(0)).toBe(0);
  });
});

describe("estimateCost - worst case admission", () => {
  it("charges the FULL output ceiling, not a guess at the real length", () => {
    // This is the property that makes the cap hold: admission is decided on
    // what a call COULD cost, never on what it probably will.
    const cost = estimateCost(0, 16_000, FLASH);
    expect(cost).toBeCloseTo((16_000 / 1e6) * FLASH.output, 10);
  });

  it("adds input and output", () => {
    const chars = 35_000; // 10,000 tokens at 3.5 chars/token
    const expected =
      (estimateInputTokens(chars) / 1e6) * PLUS.input + (8_000 / 1e6) * PLUS.output;
    expect(estimateCost(chars, 8_000, PLUS)).toBeCloseTo(expected, 10);
  });

  it("is monotonic in payload size", () => {
    const a = estimateCost(1_000, 16_000, FLASH);
    const b = estimateCost(100_000, 16_000, FLASH);
    expect(b).toBeGreaterThan(a);
  });

  it("never returns a negative cost", () => {
    expect(estimateCost(0, 0, FLASH)).toBe(0);
  });
});

describe("actualCost vs estimateCost", () => {
  it("actual is at most the estimate for the same call", () => {
    // The estimate assumed a full-length report; the real one came back short.
    // If this ever inverts, the budget can be overshot.
    const chars = 50_000;
    const maxTokens = 16_000;
    const estimate = estimateCost(chars, maxTokens, PLUS);
    const actual = actualCost(estimateInputTokens(chars), 3_000, PLUS);
    expect(actual).toBeLessThanOrEqual(estimate);
  });
});

describe("the pricing claim the whole ladder rests on", () => {
  // The README and the cost model both assert Opus is ~100x flash on input and
  // ~60x on output. If a price table is edited, that argument must be re-checked
  // rather than silently becoming false.
  it("Opus input is ~100x qwen-flash", () => {
    expect(OPUS.input / FLASH.input).toBeCloseTo(100, 5);
  });

  it("Opus output is ~62x qwen-flash", () => {
    expect(OPUS.output / FLASH.output).toBeCloseTo(62.5, 5);
  });

  it("output tokens dominate a typical audit - why AUDIT_MAX_TOKENS is the strongest lever", () => {
    const chars = 5_000; // a small file, the common case
    const inputPart = (estimateInputTokens(chars) / 1e6) * FLASH.input;
    const outputPart = (16_000 / 1e6) * FLASH.output;
    expect(outputPart).toBeGreaterThan(inputPart * 50);
  });
});

describe("formatting - small amounts must not read as free", () => {
  it("keeps precision below a cent", () => {
    // "$0.00" invites running a batch that is not free.
    expect(formatUsd(0.0004)).toBe("$0.0004");
    expect(formatUsd(0.004)).toBe("$0.0040");
  });

  it("shows exactly zero as zero", () => {
    expect(formatUsd(0)).toBe("$0.00");
  });

  it("uses three decimals under a dollar and two above", () => {
    expect(formatUsd(0.25)).toBe("$0.250");
    expect(formatUsd(12.5)).toBe("$12.50");
  });

  it("abbreviates token counts", () => {
    expect(formatTokens(999)).toBe("999");
    expect(formatTokens(1_500)).toBe("1.5k");
    expect(formatTokens(2_400_000)).toBe("2.4M");
  });
});
