/**
 * ===========================================================================
 *  4.4  SECURITY HEADERS - instructions the browser enforces for you
 * ===========================================================================
 *
 *  THE IDEA
 *    These headers do nothing on the server. They are orders to the BROWSER
 *    about what it may do with your page. That makes them unusually good
 *    value: a handful of strings buy protections you would otherwise have to
 *    build.
 *
 *  THE ONE THAT MATTERS MOST
 *    Content-Security-Policy lists where scripts may come from. With
 *    "script-src 'self'", a <script> tag injected into the page simply does
 *    not run - the browser refuses it. That is XSS defeated at the point of
 *    execution rather than at the point of input.
 *
 *    Note the production/development split: 'unsafe-inline' would negate most
 *    of what CSP buys, but Vite's dev server injects inline hot-reload
 *    scripts. So it is allowed in development only, and the production bundle
 *    (which needs only external module scripts) runs under the strict policy.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a third-party script, font, or API host (it must be named in
 *      the matching CSP directive or the browser will block it)
 */
import type { Request, Response, NextFunction } from "express";
import { IS_PRODUCTION } from "../01-config/env.js";

/**
 * Is this request actually arriving over TLS?
 *
 * Behind a proxy the socket is plain HTTP and only X-Forwarded-Proto says
 * otherwise - which Express exposes as req.secure once "trust proxy" is set
 * correctly (8.1). Both checks are needed: neither is sufficient alone.
 */
function isSecureRequest(req: Request): boolean {
  return req.secure || req.protocol === "https";
}

const CSP_DIRECTIVES = (secure: boolean) => [
  "default-src 'self'",
  IS_PRODUCTION ? "script-src 'self'" : "script-src 'self' 'unsafe-inline'",
  // The type system loads Geist from Google Fonts (src/index.css). The
  // stylesheet comes from fonts.googleapis.com and the font files it references
  // from fonts.gstatic.com, so both are named here - without them the browser
  // blocks the stylesheet and the UI silently falls back to a system font. This
  // is a stylesheet host, not a script host: it cannot run code.
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "img-src 'self' data:",
  "connect-src 'self' https://*.supabase.co",
  "font-src 'self' https://fonts.gstatic.com",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  // Same reasoning as HSTS above: this instructs the browser to rewrite every
  // http:// subresource to https://. On a plain-HTTP origin that is a
  // guaranteed way to break your own page.
  ...(secure ? ["upgrade-insecure-requests"] : []),
];

export function securityHeaders(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  // Do not guess a file's type from its content - obey the declared type.
  res.setHeader("X-Content-Type-Options", "nosniff");
  // Refuse to be embedded in a frame (defeats clickjacking).
  res.setHeader("X-Frame-Options", "DENY");
  // Always use HTTPS for this host, for the next two years.
  //
  // ONLY over a connection that is already HTTPS. This header used to be sent
  // unconditionally, including on http://localhost, and it broke development
  // in Safari completely:
  //
  //   1. Safari recorded the HSTS entry for "localhost".
  //   2. Every later visit was force-upgraded to https://localhost:3000.
  //   3. The server speaks plain HTTP, so the JS and CSS failed with
  //      "An SSL error has occurred", and the page rendered BLANK.
  //   4. The entry persists for two years, so it kept happening after a
  //      rebuild, a restart, and a cache clear.
  //
  // The RFC says a user agent must ignore HSTS received over a non-secure
  // transport, but browsers with HTTPS-first upgrading do not all behave that
  // way - and relying on every browser to protect you from a header you should
  // not have sent is not a plan. Send it only where it is meaningful.
  if (isSecureRequest(req))
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=63072000; includeSubDomains; preload",
    );
  // Do not leak the full URL to other sites in the Referer header.
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  // This page needs none of these devices - refuse them all.
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=()",
  );
  // Isolate this page from other tabs and cross-origin resources.
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");

  res.setHeader(
    "Content-Security-Policy",
    CSP_DIRECTIVES(isSecureRequest(req)).join("; "),
  );

  // Do not advertise the framework - free reconnaissance for an attacker.
  res.removeHeader("X-Powered-By");
  next();
}
