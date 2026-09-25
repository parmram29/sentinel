
import type { Request, Response, NextFunction } from "express";

const ALLOWED_ORIGINS = new Set([
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  ...(process.env.ALLOWED_ORIGIN ? [process.env.ALLOWED_ORIGIN] : []),
]);

const EXPOSED_HEADERS = [
  "X-Audit-Cost-Usd",
  "X-Audit-Input-Tokens",
  "X-Audit-Output-Tokens",
  "X-Audit-Model",
  "X-Audit-Path",
  "X-Request-Id",
].join(", ");

export function corsMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    
    
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Expose-Headers", EXPOSED_HEADERS);
  res.setHeader("Access-Control-Max-Age", "86400");

  
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
}
