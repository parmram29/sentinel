/**
 * ===========================================================================
 *  3.16  CAPTCHA - proving there is a person on the other end
 * ===========================================================================
 *
 *  WHAT PROBLEM THIS ACTUALLY SOLVES, AND WHAT IT DOES NOT
 *    Two endpoints in this application can be abused by a program at a rate
 *    no person could manage:
 *
 *      the public demo audit   every request spends the OWNER'S money with a
 *                              provider. A script can drain a month's budget
 *                              in an afternoon, and the rate limiter only
 *                              decides how long the afternoon takes.
 *
 *      login                   guessing is the attack. Rate limits and
 *                              strikes (3.1) make it slow; they do not make
 *                              it stop, and a distributed attempt spreads
 *                              itself across addresses until it does not
 *                              trip either.
 *
 *    A CAPTCHA is not a defence against a determined attacker. Solving
 *    services exist and cost fractions of a cent. What it removes is the
 *    CHEAP attacker - the scraper, the credential-stuffing list, the bored
 *    script - which is the population that actually shows up to a small
 *    site.
 *
 *    It is therefore a cost control and a nuisance filter, in front of the
 *    real defences, and it is described that way rather than as security.
 *
 *  WHY TURNSTILE
 *    Cloudflare Turnstile is free, has no per-request billing to be surprised
 *    by, and does not make visitors label traffic lights for somebody else's
 *    training set. It sets no third-party tracking cookie, which matters for
 *    a tool whose whole argument is that it does not quietly exfiltrate its
 *    users.
 *
 *    The verification protocol is one POST to Cloudflare with two fields, so
 *    swapping it for hCaptcha later is a URL and a field name.
 *
 *  ===========================================================================
 *  ABSENT BY DEFAULT, AND SILENT
 *  ===========================================================================
 *    No TURNSTILE_SECRET_KEY means no CAPTCHA, and every route behaves exactly
 *    as it did before. This is deliberate and it is not laziness:
 *
 *      - the Kali machine runs offline, and a check that needs Cloudflare
 *        would make the whole product depend on the network to log in;
 *      - the evaluation harness and the test suite must not need an internet
 *        round trip to audit a file;
 *      - most people running this run it for themselves, where there is no
 *        anonymous traffic to filter.
 *
 *    The same pattern as KEV and NVD: enrichment that is off has to be
 *    VISIBLE as off, which is why doctor and the startup banner both report
 *    it rather than leaving the operator to guess.
 *
 *  IT FAILS CLOSED, AND HOW TO RECOVER
 *    If Cloudflare cannot be reached, verification fails and the request is
 *    refused. Failing open would mean an attacker who can block one outbound
 *    request - or simply wait for an outage - turns the check off, which is
 *    the fail-open bug this project already fixed once in its IP guards.
 *
 *    The recovery is deliberate rather than automatic: remove
 *    TURNSTILE_SECRET_KEY from .env and restart. An operator locked out of
 *    their own machine has shell access to that machine, and a switch they
 *    have to throw themselves is a switch an attacker cannot throw for them.
 *
 *  EDIT THIS FILE WHEN
 *    - the CAPTCHA provider changes (VERIFY_URL and the response shape)
 */
import type { NextFunction, Request, Response } from "express";
import { envStr, envNum } from "../01-config/env.js";
import { siem } from "../02-observability/siem.js";
import { getIP, getRid } from "../04-http/request.js";
import { strike } from "./reputation.js";

/**
 * Cloudflare's verification endpoint.
 *
 * Overridable so the tests can point it at a local server and exercise the
 * real wire format over a real socket, the same argument audit-e2e and the
 * NVD tests make for not hand-stubbing fetch.
 */
const VERIFY_URL = () =>
  envStr(
    "TURNSTILE_VERIFY_URL",
    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
  );

/**
 * Short, because a person is waiting.
 *
 * Cloudflare answers in well under a second in practice. Five is generous
 * enough to survive a slow network and short enough that an outage produces
 * a quick refusal rather than a page that appears to have frozen.
 */
const TIMEOUT_MS = () => envNum("TURNSTILE_TIMEOUT_MS", 5_000);

/**
 * The secret. NEVER prefixed VITE_.
 *
 * Vite inlines every VITE_ variable into the browser bundle as a string
 * literal. A secret there is not "hard to find", it is PUBLISHED - and this
 * particular secret is the one that decides whether a token is real, so
 * leaking it hands anybody the ability to mint their own.
 */
function secretKey(): string {
  return envStr("TURNSTILE_SECRET_KEY", "");
}

/**
 * The site key, which is PUBLIC by design - it identifies the widget to
 * Cloudflare and is visible in the page source of every site using one.
 *
 * IT IS STILL NOT A VITE_ VARIABLE, and the reason is not secrecy.
 *   A VITE_ value is frozen into the bundle at BUILD time, so the same build
 *   could not be deployed twice with different keys, and changing it would
 *   mean rebuilding rather than editing .env and restarting. It is served
 *   from /api/runtime instead, which is where this application already tells
 *   the UI how the server is configured (7.5).
 */
export function captchaSiteKey(): string {
  return envStr("TURNSTILE_SITE_KEY", "");
}

/** Configured, and therefore enforced. */
export function captchaEnabled(): boolean {
  return secretKey().length > 0;
}

/**
 * Configured badly: a secret with no site key.
 *
 * The widget cannot render without the site key, so no visitor can obtain a
 * token, so every guarded request is refused. That is a locked door with no
 * handle, and it is reported LOUDLY - by the banner, by doctor, and in the
 * refusal itself - rather than quietly disabling the check, which would turn
 * a typo into a silently unprotected demo.
 */
export function captchaMisconfigured(): boolean {
  return captchaEnabled() && captchaSiteKey().length === 0;
}

export interface CaptchaOutcome {
  ok: boolean;
  /** Cloudflare's own error codes, for the log. Never shown to the caller. */
  codes?: string[];
  reason?: string;
}

/**
 * Ask Cloudflare whether this token is real.
 *
 * THE TOKEN IS SINGLE USE AT CLOUDFLARE'S END. A second verification of the
 * same token returns timeout-or-duplicate, so replaying a captured token
 * does not work and this code does not need its own replay cache. That is a
 * property of the protocol worth knowing rather than reimplementing badly.
 */
export async function verifyCaptcha(
  token: string,
  ip: string | undefined,
): Promise<CaptchaOutcome> {
  if (!token) return { ok: false, reason: "no token supplied" };

  const body = new URLSearchParams();
  body.set("secret", secretKey());
  body.set("response", token);
  // Cloudflare uses the address to score the challenge. It is the address
  // the request already came from, so this discloses nothing new.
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
    // Timeout, DNS, TLS, offline. Fails closed - see the header.
    return {
      ok: false,
      reason: err?.name === "AbortError" ? "verifier timed out" : "verifier unreachable",
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The token, from a header rather than the body.
 *
 * Every guarded route has a different body shape - inputCode, url, email and
 * password - and threading a captcha field through all of them would put a
 * transport concern inside four unrelated payloads. A header keeps the gate
 * entirely outside the thing being requested.
 *
 * The body is accepted as a fallback because a form post is a perfectly
 * ordinary way to arrive, and refusing one on principle would be a gate that
 * fails for the wrong reason.
 */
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

  // A FAILED CHALLENGE IS NOT A STRIKE, AND A MISSING ONE IS NOT EITHER.
  //   People fail these. A widget expires while somebody reads the page, a
  //   privacy extension blocks the frame, a phone loses signal mid-submit.
  //   Striking on that would ban ordinary visitors for having a slow morning.
  //
  //   It is logged, because a flood of failures against one address is worth
  //   seeing, and 3.1 already reacts to the volume through the rate limiter.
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

/** Guard every request to this route. Used for login. */
export function requireHuman(what: string) {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!captchaEnabled()) return next();
    return guard(req, res, next, what);
  };
}

/**
 * Guard only ANONYMOUS demo traffic.
 *
 * WHY AN OPERATOR IS NOT CHALLENGED
 *   They have already proved who they are with a password this server hashed
 *   with argon2id, and they are spending a budget that is their own. Making
 *   them solve a puzzle to audit their own file adds friction to the one
 *   person entitled to be here and removes no risk at all - a session cookie
 *   is a far stronger claim than a challenge token.
 *
 *   allowAnalysis (5.2) has already decided this and set req.isPublic, so
 *   this reads that decision rather than making a second, possibly different
 *   one about who counts as a visitor.
 */
export function requireHumanIfPublic(what: string) {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!captchaEnabled()) return next();
    if (req.isPublic !== true) return next();
    return guard(req, res, next, what);
  };
}

/** One line for the startup banner and for doctor. */
export function captchaStatus(): string {
  if (!captchaEnabled()) return "off (no TURNSTILE_SECRET_KEY)";
  if (captchaMisconfigured()) return "BROKEN - secret set, TURNSTILE_SITE_KEY missing";
  return "Turnstile on public audits and login";
}
