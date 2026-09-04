/**
 * Tests for security headers (server section 4.4).
 *
 * THE BUG THESE EXIST FOR
 *   Strict-Transport-Security was sent unconditionally, including over plain
 *   http://localhost. Safari recorded the HSTS entry for "localhost" and then
 *   force-upgraded every later visit to https://localhost:3000. The server
 *   speaks plain HTTP, so the JS and CSS failed with
 *
 *       Failed to load resource: An SSL error has occurred
 *
 *   ...and the page rendered blank. The entry persists for TWO YEARS, so it
 *   survived rebuilds, restarts and cache clears. Chrome was unaffected, which
 *   made it look like a Safari bug rather than a header we should never have
 *   sent.
 *
 *   upgrade-insecure-requests in the CSP has the same failure mode: it tells
 *   the browser to rewrite http:// subresources to https://.
 */
import { describe, expect, it } from "vitest";
import { securityHeaders } from "../04-http/headers.js";

/** Minimal Express-shaped stand-ins - enough for a header-setting middleware. */
function run(secure: boolean) {
  const headers = new Map<string, string>();
  const req = { secure, protocol: secure ? "https" : "http" } as any;
  const res = {
    setHeader: (k: string, v: string) => headers.set(k.toLowerCase(), v),
    removeHeader: (k: string) => headers.delete(k.toLowerCase()),
  } as any;
  let nexted = false;
  securityHeaders(req, res, () => {
    nexted = true;
  });
  return { headers, nexted };
}

describe("4.4 HSTS is sent ONLY over HTTPS", () => {
  it("does NOT send HSTS over plain HTTP", () => {
    expect(run(false).headers.has("strict-transport-security")).toBe(false);
  });

  it("sends HSTS over HTTPS", () => {
    const v = run(true).headers.get("strict-transport-security");
    expect(v).toContain("max-age=");
  });

  it("does NOT send upgrade-insecure-requests over plain HTTP", () => {
    expect(run(false).headers.get("content-security-policy")).not.toContain(
      "upgrade-insecure-requests",
    );
  });

  it("sends upgrade-insecure-requests over HTTPS", () => {
    expect(run(true).headers.get("content-security-policy")).toContain(
      "upgrade-insecure-requests",
    );
  });
});

describe("4.4 the protections that apply on ANY transport still do", () => {
  // Only the two HTTPS-specific directives are conditional. Everything else
  // protects a plain-HTTP page just as much, so dropping any of them would be
  // a real regression.
  it.each([
    ["x-content-type-options", "nosniff"],
    ["x-frame-options", "DENY"],
    ["referrer-policy", "strict-origin-when-cross-origin"],
    ["cross-origin-opener-policy", "same-origin"],
  ])("sends %s over plain HTTP", (header, value) => {
    expect(run(false).headers.get(header)).toBe(value);
  });

  it("always sends a CSP", () => {
    expect(run(false).headers.get("content-security-policy")).toContain(
      "default-src 'self'",
    );
  });

  it("never advertises the framework", () => {
    expect(run(false).headers.has("x-powered-by")).toBe(false);
  });

  it("calls next() so the request continues", () => {
    expect(run(false).nexted).toBe(true);
    expect(run(true).nexted).toBe(true);
  });
});
