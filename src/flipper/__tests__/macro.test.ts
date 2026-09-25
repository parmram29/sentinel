import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runMacro } from "../macro.js";

describe("F.5 runMacro", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("taps each step in order with a delay between presses", async () => {
    const pressed: string[] = [];
    const tap = vi.fn(async (key: string) => {
      pressed.push(key);
    });

    const run = runMacro(["DOWN", "DOWN", "OK"], tap, 150);

    await vi.advanceTimersByTimeAsync(0);
    expect(pressed).toEqual(["DOWN"]);

    await vi.advanceTimersByTimeAsync(150);
    expect(pressed).toEqual(["DOWN", "DOWN"]);

    await vi.advanceTimersByTimeAsync(150);
    expect(pressed).toEqual(["DOWN", "DOWN", "OK"]);

    await run;
    expect(tap).toHaveBeenCalledTimes(3);
  });

  it("does nothing for an empty macro", async () => {
    const tap = vi.fn(async () => {});
    await runMacro([], tap);
    expect(tap).not.toHaveBeenCalled();
  });

  it("stops and propagates if a press fails partway through", async () => {
    const pressed: string[] = [];
    const tap = vi.fn(async (key: string) => {
      pressed.push(key);
      if (key === "OK") throw new Error("device refused input");
    });

    const run = runMacro(["DOWN", "OK", "BACK"], tap, 0);
    await expect(run).rejects.toThrow(/refused/);
    expect(pressed).toEqual(["DOWN", "OK"]);
  });
});
