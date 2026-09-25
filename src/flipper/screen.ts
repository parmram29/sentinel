
export const SCREEN_W = 128;
export const SCREEN_H = 64;
export const FRAME_BYTES = (SCREEN_W * SCREEN_H) / 8; 


export function framePixel(data: Uint8Array, x: number, y: number): boolean {
  if (x < 0 || x >= SCREEN_W || y < 0 || y >= SCREEN_H) return false;
  const byte = data[(y >> 3) * SCREEN_W + x];
  if (byte === undefined) return false;
  return ((byte >> (y & 7)) & 1) === 1;
}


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
