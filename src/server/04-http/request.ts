
import type { Request, Response, NextFunction } from "express";
import crypto from "crypto";

export function attachRequestId(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const rid = crypto.randomUUID();
  req.rid = rid;
  res.setHeader("X-Request-Id", rid);
  next();
}

export function getRid(req: Request): string {
  return req.rid ?? "no-rid";
}

export function getIP(req: Request): string {
  return (req.ip ?? req.socket.remoteAddress ?? "unknown").replace(
    /^::ffff:/,
    "",
  );
}


export function isPublicRequest(req: Request): boolean {
  return req.isPublic === true;
}


export function getUser(req: Request) {
  return req.user ?? null;
}
