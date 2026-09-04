/**
 * Tests for newId (src/lib/id.ts).
 *
 * These exist because calling crypto.randomUUID() directly produced a BLANK
 * WHITE PAGE in Safari while working perfectly in Chrome. The API needs both
 * Safari 15.4+ and a secure context, and Safari does not reliably treat
 * http://localhost as secure - so it was undefined on exactly the URL used for
 * development, and the throw unmounted the whole React tree.
 *
 * Each case below removes one capability and asserts the page would still
 * render.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { newId } from "../../lib/id.js";

const UUID_SHAPE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const realCrypto = globalThis.crypto;

afterEach(() => {
  Object.defineProperty(globalThis, "crypto", {
    value: realCrypto,
    configurable: true,
    writable: true,
  });
  vi.restoreAllMocks();
});

const setCrypto = (value: unknown) =>
  Object.defineProperty(globalThis, "crypto", {
    value,
    configurable: true,
    writable: true,
  });

describe("newId", () => {
  it("uses crypto.randomUUID when it works", () => {
    expect(newId()).toMatch(UUID_SHAPE);
  });

  it("falls back when randomUUID is MISSING (the Safari case)", () => {
    setCrypto({ getRandomValues: realCrypto.getRandomValues.bind(realCrypto) });
    expect(newId()).toMatch(UUID_SHAPE);
  });

  it("falls back when randomUUID THROWS", () => {
    setCrypto({
      randomUUID: () => {
        throw new Error("not a secure context");
      },
      getRandomValues: realCrypto.getRandomValues.bind(realCrypto),
    });
    expect(newId()).toMatch(UUID_SHAPE);
  });

  it("still returns an id when the whole crypto object is missing", () => {
    setCrypto(undefined);
    const id = newId();
    expect(typeof id).toBe("string");
    expect(id.length).toBeGreaterThan(8);
  });

  it("NEVER throws - a thrown id means a blank page", () => {
    for (const c of [undefined, {}, { randomUUID: null }, { getRandomValues: null }])
      expect(() => {
        setCrypto(c);
        newId();
      }).not.toThrow();
  });

  it("produces distinct ids on every path", () => {
    for (const c of [
      realCrypto,
      { getRandomValues: realCrypto.getRandomValues.bind(realCrypto) },
      undefined,
    ]) {
      setCrypto(c);
      const ids = new Set(Array.from({ length: 200 }, newId));
      expect(ids.size).toBe(200);
    }
  });

  it("sets the version 4 and variant bits on the manual path", () => {
    setCrypto({ getRandomValues: realCrypto.getRandomValues.bind(realCrypto) });
    const id = newId();
    expect(id[14]).toBe("4");
    expect(["8", "9", "a", "b"]).toContain(id[19].toLowerCase());
  });
});
