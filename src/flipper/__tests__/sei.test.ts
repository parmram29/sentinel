import { describe, expect, it } from "vitest";
import { CHI2_3_99, EmitterIdentifier, type RfObservation } from "../sei.js";

// A deterministic PRNG so "random" jitter is reproducible across runs.
function mulberry32(seed: number) {
  let a = seed;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function gaussian(rand: () => number): number {
  const u = Math.max(rand(), 1e-9);
  const v = rand();
  return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
}

function jittered(
  rand: () => number,
  base: { rssi: number; lqi: number; freqOffset: number },
): RfObservation {
  return {
    rssi: base.rssi + gaussian(rand) * 1.5,
    lqi: base.lqi + gaussian(rand) * 1.5,
    freqOffset: base.freqOffset + gaussian(rand) * 0.5,
  };
}

describe("EmitterIdentifier", () => {
  it("has no reference until an emitter has been observed", () => {
    const id = new EmitterIdentifier();
    const result = id.identify({ rssi: -60, lqi: 90, freqOffset: 3 });
    expect(result.verdict).toBe("NO_REFERENCE");
  });

  it("matches a known emitter's own signal to itself", () => {
    const rand = mulberry32(1);
    const id = new EmitterIdentifier();
    const base = { rssi: -55, lqi: 92, freqOffset: 4 };
    for (let i = 0; i < 40; i++) id.observe("garage-remote-a", jittered(rand, base));

    const result = id.identify(jittered(rand, base));
    expect(result.verdict).toBe("KNOWN_EMITTER");
    if (result.verdict === "KNOWN_EMITTER") {
      expect(result.deviceId).toBe("garage-remote-a");
      expect(result.distance).toBeLessThan(CHI2_3_99);
    }
  });

  it("flags a different transmitter with matching protocol data as unknown", () => {
    const rand = mulberry32(2);
    const id = new EmitterIdentifier();
    const base = { rssi: -55, lqi: 92, freqOffset: 4 };
    for (let i = 0; i < 40; i++) id.observe("garage-remote-a", jittered(rand, base));

    // A clone: same protocol/UID (not modelled here, that's the caller's
    // job), but a physically different transmitter with a shifted joint
    // distribution - the thing SEI is supposed to catch.
    const clone = { rssi: -55, lqi: 60, freqOffset: 20 };
    const result = id.identify(jittered(rand, clone));
    expect(result.verdict).toBe("UNKNOWN_EMITTER");
    if (result.verdict === "UNKNOWN_EMITTER") {
      expect(result.distance).toBeGreaterThan(CHI2_3_99);
    }
  });

  it("does not match against a fingerprint with too few observations", () => {
    const id = new EmitterIdentifier();
    id.observe("brand-new", { rssi: -50, lqi: 88, freqOffset: 2 });
    const result = id.identify({ rssi: -50, lqi: 88, freqOffset: 2 });
    expect(result.verdict).toBe("NO_REFERENCE");
  });

  it("builds a fingerprint whose mean tracks the observed centre", () => {
    const rand = mulberry32(3);
    const id = new EmitterIdentifier();
    const base = { rssi: -60, lqi: 80, freqOffset: -3 };
    for (let i = 0; i < 200; i++) id.observe("dev", jittered(rand, base));

    const fp = id.fingerprintOf("dev");
    expect(fp).not.toBeNull();
    expect(fp!.observations).toBe(200);
    // mean[1] tracks lqi directly (mean[0] is the lqi/rssi ratio feature).
    expect(fp!.mean[1]).toBeGreaterThan(75);
    expect(fp!.mean[1]).toBeLessThan(85);
  });
});
