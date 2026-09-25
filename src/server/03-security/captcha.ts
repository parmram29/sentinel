
import type { NextFunction, Request, Response } from "express";
import { envStr, envNum } from "../01-config/env.js";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "./reputation.js";


const VERIFY_URL = () =>
  envStr(
    "TURNSTILE_VERIFY_URL",
    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
  );


const TIMEOUT_MS = () => envNum("TURNSTILE_TIMEOUT_MS", 5_000);


function secretKey(): string {
  return envStr("TURNSTILE_SECRET_KEY", "");
}


export function captchaSiteKey(): string {
  return envStr("TURNSTILE_SITE_KEY", "");
}


export function captchaEnabled(): boolean {
  return secretKey().length > 0;
}


export function captchaMisconfigured(): boolean {
  return captchaEnabled() && captchaSiteKey().length === 0;
}

export interface CaptchaOutcome {
  ok: boolean;
  
  codes?: string[];
  reason?: string;
}


export async function verifyCaptcha(
  token: string,
  ip: string | undefined,
): Promise<CaptchaOutcome> {
  if (!token) return { ok: false, reason: "no token supplied" };

  const body = new URLSearchParams();
  body.set("secret", secretKey());
  body.set("response", token);
  
  
  if (ip) body.set("remoteip", ip);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS());

  try {
    const res = await fetch(VERIFY_URL(), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
      signal: controller.signal,
    });

    if (!res.ok) return { ok: false, reason: `verifier responded ${res.status}` };

    const json = (await res.json()) as {
      success?: boolean;
      "error-codes"?: string[];
    };

    if (json.success === true) return { ok: true };
    return { ok: false, codes: json["error-codes"] ?? [], reason: "challenge failed" };
  } catch (err: any) {
    
    return {
      ok: false,
      reason: err?.name === "AbortError" ? "verifier timed out" : "verifier unreachable",
    };
  } finally {
    clearTimeout(timer);
  }
}


function tokenFrom(req: Request): string {
  const header = req.get("x-captcha-token");
  if (header) return header.trim();
  const inBody = (req.body as any)?.captchaToken;
  return typeof inBody === "string" ? inBody.trim() : "";
}

async function guard(
  req: Request,
  res: Response,
  next: NextFunction,
  what: string,
) {
  if (captchaMisconfigured()) {
    siem("HIGH", "CAPTCHA_MISCONFIGURED", getIP(req), getRid(req), { path: req.path });
    return res.status(503).json({
      error:
        "This server has TURNSTILE_SECRET_KEY set but no TURNSTILE_SITE_KEY, so " +
        "the challenge cannot be displayed and no request can pass it. Set both, " +
        "or remove the secret to switch the challenge off.",
    });
  }

  const token = tokenFrom(req);
  const ip = getIP(req);
  const outcome = await verifyCaptcha(token, ip);

  if (outcome.ok) return next();

  
  
  
  
  
  
  
  siem("WARN", "CAPTCHA_FAILED", ip, getRid(req), {
    what,
    reason: outcome.reason,
    codes: outcome.codes,
    path: req.path,
  });

  res.status(403).json({
    error:
      token.length === 0
        ? "This server requires a challenge to be completed before this request."
        : "The challenge could not be verified. Please try again.",
    captchaRequired: true,
  });
}


export function requireHuman(what: string) {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!captchaEnabled()) return next();
    return guard(req, res, next, what);
  };
}


export function requireHumanIfPublic(what: string) {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!captchaEnabled()) return next();
    if (req.isPublic !== true) return next();
    return guard(req, res, next, what);
  };
}


export function captchaStatus(): string {
  if (!captchaEnabled()) return "off (no TURNSTILE_SECRET_KEY)";
  if (captchaMisconfigured()) return "BROKEN - secret set, TURNSTILE_SITE_KEY missing";
  return "Turnstile on public audits and login";
}
