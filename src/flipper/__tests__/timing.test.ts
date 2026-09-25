import { describe, expect, it } from "vitest";
import { detectTimingOracle, TimingBaseline } from "../timing.js";

describe("TimingBaseline", () => {
  it("reports learning until the minimum sample count is reached", () => {
    const baseline = new TimingBaseline(20);
    for (let i = 0; i < 19; i++) baseline.addSample(1000 + i);
    const verdict = baseline.assess(1005);
    expect(verdict.verdict).toBe("learning");
    if (verdict.verdict === "learning") {
      expect(verdict.samples).toBe(19);
      expect(verdict.needed).toBe(20);
    }
  });

  it("treats a read close to the learned median as normal", () => {
    const baseline = new TimingBaseline(20);
    // Tight, realistic jitter around a 1200us round trip.
    const samples = [1190, 1195, 1198, 1200, 1202, 1205, 1197, 1201, 1199, 1203,
      1196, 1200, 1204, 1198, 1201, 1199, 1202, 1200, 1197, 1203];
    for (const s of samples) baseline.addSample(s);

    const verdict = baseline.assess(1201);
    expect(verdict.verdict).toBe("normal");
  });

  it("flags a round trip far past the baseline as a suspected relay", () => {
    const baseline = new TimingBaseline(20);
    const samples = [1190, 1195, 1198, 1200, 1202, 1205, 1197, 1201, 1199, 1203,
      1196, 1200, 1204, 1198, 1201, 1199, 1202, 1200, 1197, 1203];
    for (const s of samples) baseline.addSample(s);

    // +100us round trip excess corresponds to roughly a 15m round-trip relay.
    const verdict = baseline.assess(1300);
    expect(verdict.verdict).toBe("relay_suspected");
    if (verdict.verdict === "relay_suspected") {
      expect(verdict.excessUs).toBeGreaterThan(90);
      expect(verdict.estimatedRelayDistanceM).toBeGreaterThan(0);
      expect(verdict.confidence).toBeGreaterThan(0);
    }
  });

  it("is not corrupted by a single glitched sample in the baseline", () => {
    const baseline = new TimingBaseline(20);
    const samples = [1190, 1195, 1198, 1200, 1202, 1205, 1197, 1201, 1199, 1203,
      1196, 1200, 1204, 1198, 1201, 1199, 1202, 1200, 1197, 5000];
    for (const s of samples) baseline.addSample(s);

    // A legitimate read at the normal timing should still read as normal,
    // even though one glitch sample sits in the baseline history.
    const verdict = baseline.assess(1201);
    expect(verdict.verdict).toBe("normal");
  });
});

describe("detectTimingOracle", () => {
  it("does not flag a reader whose valid/invalid timings overlap", () => {
    const valid = [50, 52, 49, 51, 50, 53, 48, 51, 50, 52];
    const invalid = [51, 49, 52, 50, 51, 50, 49, 52, 51, 50];
    const result = detectTimingOracle(valid, invalid);
    expect(result.isOracle).toBe(false);
  });

  it("flags a reader that takes measurably longer to reject a valid UID with wrong key", () => {
    const valid = [50, 52, 49, 51, 50, 53, 48, 51, 50, 52];
    const invalid = [200, 198, 205, 199, 201, 203, 197, 202, 200, 199];
    const result = detectTimingOracle(valid, invalid);
    expect(result.isOracle).toBe(true);
    expect(result.differenceUs).toBeGreaterThan(100);
  });
});
