/**
 * Flipper length-prefix framing (F.1).
 *
 * WHY THESE CASES
 *   The framing's whole job is to be correct when the transport is not tidy: a
 *   message split mid-varint, two messages in one read, a single byte at a time.
 *   Each test states its own premise with real byte patterns - the varint
 *   lengths are computed, not stubbed - so a pass means the reassembly works,
 *   not that a mock agreed with itself.
 *
 * RESUME(flipper-real-frame) KNOWN
 *   Task 2's exit is "parses a captured REAL frame from the device". That
 *   capture is a device-side step of the V0.5 spike; drop the bytes into a
 *   fixture here and assert the generated code decodes them once the .proto set
 *   is in data/flipper-proto/. Until then these synthetic frames exercise the
 *   framing itself, which is the part that has no device dependency.
 */
import { describe, expect, it } from "vitest";
import {
  encodeVarint,
  frame,
  FrameReader,
  MAX_FRAME_BYTES,
  readVarint,
} from "../framing.js";

/** A message of `n` bytes with recognisable, non-zero content. */
function body(n: number, seed = 1): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + seed) & 0xff;
  return out;
}

describe("F.1 varint", () => {
  it("round-trips values that need one and two bytes", () => {
    for (const v of [0, 1, 127, 128, 255, 300, 16384, 1_000_000]) {
      const enc = encodeVarint(v);
      const dec = readVarint(enc);
      expect(dec).not.toBeNull();
      expect(dec!.value).toBe(v);
      expect(dec!.length).toBe(enc.length);
    }
  });

  it("returns null on an incomplete varint rather than guessing", () => {
    // 0x80 has the continuation bit set with no following byte: not done yet.
    expect(readVarint(Uint8Array.from([0x80]))).toBeNull();
  });

  it("uses more than one byte once the length exceeds 127", () => {
    expect(encodeVarint(127).length).toBe(1);
    expect(encodeVarint(128).length).toBe(2);
  });
});

describe("F.1 FrameReader reassembly", () => {
  it("round-trips a framed message", () => {
    const msg = body(200); // > 127 so the length prefix is two varint bytes
    const reader = new FrameReader();
    const out = reader.push(frame(msg));
    expect(out).toHaveLength(1);
    expect(Array.from(out[0])).toEqual(Array.from(msg));
    expect(reader.pending).toBe(0);
  });

  it("gives the identical result byte-at-a-time as in one chunk", () => {
    const msg = body(300, 7);
    const wire = frame(msg);

    const oneShot = new FrameReader().push(wire);

    const dripped: Uint8Array[] = [];
    const reader = new FrameReader();
    for (const byte of wire) dripped.push(...reader.push(Uint8Array.of(byte)));

    expect(dripped).toHaveLength(1);
    expect(Array.from(dripped[0])).toEqual(Array.from(oneShot[0]));
    expect(Array.from(dripped[0])).toEqual(Array.from(msg));
  });

  it("emits two messages delivered in a single chunk", () => {
    const a = body(10, 1);
    const b = body(20, 2);
    const reader = new FrameReader();
    const out = reader.push(concatAll(frame(a), frame(b)));
    expect(out).toHaveLength(2);
    expect(Array.from(out[0])).toEqual(Array.from(a));
    expect(Array.from(out[1])).toEqual(Array.from(b));
  });

  it("holds a partial message and completes it on the next chunk", () => {
    const msg = body(50);
    const wire = frame(msg);
    const reader = new FrameReader();

    const first = reader.push(wire.slice(0, 20));
    expect(first).toHaveLength(0);
    expect(reader.pending).toBe(20);

    const second = reader.push(wire.slice(20));
    expect(second).toHaveLength(1);
    expect(Array.from(second[0])).toEqual(Array.from(msg));
    expect(reader.pending).toBe(0);
  });

  it("splits the varint prefix across chunks without losing the frame", () => {
    const msg = body(500); // two-byte length prefix
    const wire = frame(msg);
    const reader = new FrameReader();

    // Deliver only the first prefix byte: not even a full length yet.
    expect(reader.push(wire.slice(0, 1))).toHaveLength(0);
    const rest = reader.push(wire.slice(1));
    expect(rest).toHaveLength(1);
    expect(Array.from(rest[0])).toEqual(Array.from(msg));
  });

  it("fails closed on a length past MAX_FRAME_BYTES instead of buffering forever", () => {
    const reader = new FrameReader();
    const hugeLen = encodeVarint(MAX_FRAME_BYTES + 1);
    expect(() => reader.push(hugeLen)).toThrow(/exceeds MAX_FRAME_BYTES/);
  });
});

function concatAll(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}
