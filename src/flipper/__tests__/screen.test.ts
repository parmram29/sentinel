/**
 * Flipper framebuffer decode (F.5).
 *
 * WHY THESE CASES
 *   The packing is the one thing easy to get subtly wrong - a page-major,
 *   bit-within-column layout, not row-major. So the tests set individual bytes
 *   and assert exactly which pixels light, rather than trusting a round-trip.
 */
import { describe, expect, it } from "vitest";
import { FRAME_BYTES, SCREEN_W, framePixel, frameToRgba } from "../screen.js";

describe("F.5 framePixel", () => {
  it("maps byte 0 bit 0 to the top-left pixel", () => {
    const fb = new Uint8Array(FRAME_BYTES);
    fb[0] = 0b0000_0001; // column 0, page 0, top bit
    expect(framePixel(fb, 0, 0)).toBe(true);
    expect(framePixel(fb, 0, 1)).toBe(false);
    expect(framePixel(fb, 1, 0)).toBe(false);
  });

  it("uses bit (y & 7) within a page and page (y >> 3) down the column", () => {
    const fb = new Uint8Array(FRAME_BYTES);
    fb[0] = 0b1000_0000; // column 0, page 0, bit 7 -> pixel (0, 7)
    fb[SCREEN_W] = 0b0000_0001; // column 0, page 1, bit 0 -> pixel (0, 8)
    expect(framePixel(fb, 0, 7)).toBe(true);
    expect(framePixel(fb, 0, 8)).toBe(true);
    expect(framePixel(fb, 0, 6)).toBe(false);
  });

  it("treats out-of-range coordinates as off", () => {
    const fb = new Uint8Array(FRAME_BYTES).fill(0xff);
    expect(framePixel(fb, -1, 0)).toBe(false);
    expect(framePixel(fb, SCREEN_W, 0)).toBe(false);
    expect(framePixel(fb, 0, 64)).toBe(false);
  });
});

describe("F.5 frameToRgba", () => {
  it("paints lit pixels in the on colour and the rest in off, always opaque", () => {
    const fb = new Uint8Array(FRAME_BYTES);
    fb[0] = 0b0000_0001; // only pixel (0,0)
    const rgba = frameToRgba(fb, [255, 128, 0], [10, 10, 10]);
    expect(Array.from(rgba.slice(0, 4))).toEqual([255, 128, 0, 255]); // (0,0) on
    // pixel (1,0) is the next block of four
    expect(Array.from(rgba.slice(4, 8))).toEqual([10, 10, 10, 255]); // off
  });
});
