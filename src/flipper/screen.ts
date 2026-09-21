/**
 * ===========================================================================
 *  FLIPPER F.5  SCREEN - decode the mirrored framebuffer
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    The Flipper streams its display as a 1024-byte framebuffer (gui_screen_frame,
 *    F.3). This turns that into pixels a canvas can paint. It is pure logic with
 *    no DOM, so the packing - the one part that is easy to get subtly wrong - is
 *    unit tested; the panel does the drawing.
 *
 *  THE PACKING (same as the SSD1306-style display it drives)
 *    128 columns x 64 rows, one bit per pixel. Bytes are column-major in 8-row
 *    PAGES: byte index (page * 128 + x) holds the eight vertical pixels of
 *    column x in that page, LSB at the top of the page. So the pixel at (x, y)
 *    is bit (y & 7) of byte ((y >> 3) * 128 + x).
 *
 *  EDIT THIS FILE WHEN
 *    - a firmware changes the framebuffer size or orientation (the RPC carries an
 *      orientation field; wire it here if a rotated device shows up).
 */
export const SCREEN_W = 128;
export const SCREEN_H = 64;
export const FRAME_BYTES = (SCREEN_W * SCREEN_H) / 8; // 1024

/** True when pixel (x, y) is lit in this framebuffer. Out-of-range is off. */
export function framePixel(data: Uint8Array, x: number, y: number): boolean {
  if (x < 0 || x >= SCREEN_W || y < 0 || y >= SCREEN_H) return false;
  const byte = data[(y >> 3) * SCREEN_W + x];
  if (byte === undefined) return false;
  return ((byte >> (y & 7)) & 1) === 1;
}

/**
 * Expand a framebuffer into RGBA pixels for a 128x64 ImageData, lit pixels in
 * `on` and the rest in `off`. Colours are [r,g,b]; alpha is always opaque.
 */
export function frameToRgba(
  data: Uint8Array,
  on: [number, number, number],
  off: [number, number, number],
): Uint8ClampedArray {
  const out = new Uint8ClampedArray(SCREEN_W * SCREEN_H * 4);
  for (let y = 0; y < SCREEN_H; y++) {
    for (let x = 0; x < SCREEN_W; x++) {
      const [r, g, b] = framePixel(data, x, y) ? on : off;
      const i = (y * SCREEN_W + x) * 4;
      out[i] = r;
      out[i + 1] = g;
      out[i + 2] = b;
      out[i + 3] = 255;
    }
  }
  return out;
}
