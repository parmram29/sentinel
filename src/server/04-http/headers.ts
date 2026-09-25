
import type { Request, Response, NextFunction } from "express";
import { IS_PRODUCTION } from "../01-config/env.js";


function isSecureRequest(req: Request): boolean {
  return req.secure || req.protocol === "https";
}

const CSP_DIRECTIVES = (secure: boolean) => [
  "default-src 'self'",
  IS_PRODUCTION ? "script-src 'self'" : "script-src 'self' 'unsafe-inline'",
  
  
  
  
  
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "img-src 'self' data:",
  "connect-src 'self' https://*.supabase.co",
  "font-src 'self' https://fonts.gstatic.com",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  
  
  
  ...(secure ? ["upgrade-insecure-requests"] : []),
];

export function securityHeaders(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  
  res.setHeader("X-Content-Type-Options", "nosniff");
  
  res.setHeader("X-Frame-Options", "DENY");
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  
  if (isSecureRequest(req))
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=63072000; includeSubDomains; preload",
    );
  
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=()",
  );
  
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Cross-Origin-Embedder-Policy", "require-corp");

  res.setHeader(
    "Content-Security-Policy",
    CSP_DIRECTIVES(isSecureRequest(req)).join("; "),
  );

  
  res.removeHeader("X-Powered-By");
  next();
}
