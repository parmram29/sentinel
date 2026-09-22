/**
 * ===========================================================================
 *  8.1  THE ASSEMBLY - middleware order is the security design
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Builds the Express app: middleware first, in a deliberate order, then the
 *    routes, then the front end.
 *
 *  READ THE ORDER BELOW AS A DESIGN DOCUMENT
 *    Middleware runs top to bottom, and each layer can end the request. The
 *    order is chosen so the CHEAPEST refusals happen first:
 *
 *      1. requestId     stamp it so every later log line ties together
 *      2. headers       tell the browser what it may do
 *      3. health        the probe, ABOVE the IP controls - see below
 *      4. cors          answer preflights before doing any work
 *      5. ipGuard       already blocked? Map lookup, microseconds
 *      6. uaGuard       announces itself as a scanner? one regex
 *      7. json parser   now, and only now, spend effort reading the body
 *      8. honeypot      asked for a trap path? block outright
 *      9. routes        the actual work
 *
 *    Moving the AI call earlier in that list would mean paying for requests
 *    that layer 5 was about to reject.
 *
 *  THE SECOND EXCEPTION - /health sits above the IP controls
 *    Layer 3 is deliberately in front of layers 5 and 6. A container health
 *    probe polls constantly from one address, so the rate limiter and the
 *    reputation system would eventually block it, /health would start
 *    failing, and Docker would restart a healthy container on a loop. It is
 *    safe up there because the route accepts no input at all. See 7.11.
 *
 *  THE ONE EXCEPTION - the webhook's raw body
 *    Layer 6 SKIPS /api/webhook. That route verifies an HMAC over the exact
 *    bytes GitHub signed, and a JSON parser would consume them first, leaving
 *    a parsed object that cannot be re-hashed. This used to break every
 *    webhook. See 7.4.
 *
 *  EDIT THIS FILE WHEN
 *    - you add a route (register it below, and pick its guards deliberately)
 *    - you add middleware (think hard about WHERE in the order it belongs)
 */
import express, { type Request, type Response, type NextFunction } from "express";
import path from "path";
import crypto from "crypto";

import { IS_PRODUCTION, TRUST_PROXY_HOPS } from "../01-config/env.js";
import { JSON_BODY_LIMIT_BYTES, RATE_LIMITS } from "../01-config/limits.js";
import { siem } from "../02-observability/siem.js";
import { blockIP } from "../03-security/reputation.js";
import { HONEYPOT_PATHS } from "../03-security/honeypot.js";
import { attachRequestId, getIP, getRid } from "../04-http/request.js";
import { securityHeaders } from "../04-http/headers.js";
import { corsMiddleware } from "../04-http/cors.js";
import { ipGuard, uaGuard } from "../04-http/guards.js";
import { rateLimit } from "../04-http/rate-limit.js";
import { allowAnalysis, requireOperator } from "../05-auth/access.js";
import { requireHuman, requireHumanIfPublic } from "../03-security/captcha.js";
import {
  bearerAuth,
  rejectBearer,
  requireScopeOrSession,
} from "../05-auth/bearer.js";
import { registerSink } from "../02-observability/siem.js";
import { guardEventSink } from "../02-data/guard-event.js";
import { hasDatabase } from "../02-data/pool.js";

import { auditRoute } from "../07-routes/audit.js";
import { urlScanRoute } from "../07-routes/url-scan.js";
import { executeRoute } from "../07-routes/execute.js";
import { scanRoute } from "../07-routes/scan.js";
import { hostAuditRoute } from "../07-routes/host.audit.js";
import { webhookRoute } from "../07-routes/webhook.js";
import { runtimeRoute } from "../07-routes/runtime.js";
import { budgetRoute } from "../07-routes/budget.js";
import {
  historyItemRoute,
  historyRoute,
  searchRoute,
} from "../07-routes/history.js";
import { loginRoute, logoutRoute, meRoute } from "../07-routes/auth.js";
import { batchRoute, batchStatusRoute } from "../07-routes/batch.js";
import { startAuditWorker } from "../06-ai/worker.js";
import { eventsRoute } from "../07-routes/events.js";
import { eventsIngestRoute } from "../07-routes/events.ingest.js";
import { detectionsRoute } from "../07-routes/detections.js";
import { healthRoute } from "../07-routes/health.js";

export async function createApp() {
  const app = express();

  // -------------------------------------------------------------------------
  // 8.1.1  How many proxies to believe
  // -------------------------------------------------------------------------
  // Every IP-based control (rate limit, block list, honeypot) trusts req.ip,
  // which is only correct when this matches the real number of proxy hops in
  // front of the app. Trusting a hop that is not there lets a client set
  // X-Forwarded-For and choose its own identity - defeating all of them at
  // once. Default 0 (direct connection); deployments behind a proxy opt in.
  app.set("trust proxy", TRUST_PROXY_HOPS);

  // -------------------------------------------------------------------------
  // 8.1.2  Middleware, cheapest refusal first
  // -------------------------------------------------------------------------
  // Wire the durable event sink. 02-observability and 02-data are siblings
  // and neither imports the other, so this - the top layer, whose job is
  // composing the pieces - is where they meet.
  if (hasDatabase()) registerSink(guardEventSink);

  // Start consuming queued audits. Failing to start the worker must NOT stop
  // the server: synchronous audits, history, search and everything else keep
  // working, and only the batch endpoint is affected. A queue is a feature,
  // not a prerequisite.
  if (hasDatabase()) {
    startAuditWorker()
      .then((started) => {
        if (!started) console.error("[app] audit worker did not start");
      })
      .catch((err) =>
        console.error(
          "[app] audit worker failed to start:",
          err instanceof Error ? err.message : err,
        ),
      );
  }

  app.use(attachRequestId);
  app.use(securityHeaders);

  // ABOVE EVERY IP CONTROL, ON PURPOSE.
  //
  // The infrastructure's health probe is the most repetitive caller this
  // server will ever have. Behind the rate limiter and the reputation system
  // it would strike itself out, start failing, and make Docker restart a
  // perfectly healthy container - for ever. 7.11 has the full sequence.
  //
  // It is safe this high because it takes no input: no body, no parameters
  // that reach a query, no authentication, and one trivial timed SELECT.
  app.get("/health", healthRoute);

  app.use(corsMiddleware);
  app.use(ipGuard);
  app.use(uaGuard);

  // The byte ceiling sits above the character cap on purpose (see
  // JSON_BODY_LIMIT_BYTES in 1.2): a max-size audit must reach the route so it
  // can answer with the specific character-limit message, rather than being
  // cut off here with a generic "entity too large".
  const jsonParser = express.json({ limit: JSON_BODY_LIMIT_BYTES });
  app.use((req: Request, res: Response, next: NextFunction) =>
    req.path === "/api/webhook" ? next() : jsonParser(req, res, next),
  );

  app.use(honeypotTrap);

  // -------------------------------------------------------------------------
  // 8.1.3  Routes - each with the guards it needs, and no more
  // -------------------------------------------------------------------------
  const [auditMax, auditWindow] = RATE_LIMITS.audit;
  const [execMax, execWindow] = RATE_LIMITS.execute;
  const [hookMax, hookWindow] = RATE_LIMITS.webhook;

  // The audit-family limiter exempts operators: the request-count cap is an
  // anonymous abuse guard, and an operator running a batch of their own files
  // should not be throttled by it (their spend is bounded by the budget, 6.2).
  const auditLimiter = rateLimit(auditMax, auditWindow, { skipOperators: true });

  // Resolve a service token (5.4) before any gate runs, so each gate below
  // knows whether it is looking at a program or a person. An absent token is
  // not an error here; an INVALID one is refused immediately, because a
  // revoked token silently falling back to demo limits would make revocation
  // look broken to the operator who performed it.
  app.use("/api", bearerAuth);

  // Analysis: a scoped token, or an operator, or - when PUBLIC_DEMO is on -
  // an anonymous visitor on the smaller limits.
  //
  // THE CAPTCHA SITS AFTER THE GATE, NOT BEFORE IT, and the order is the
  // whole design (3.16). requireScopeOrSession decides WHO this is and sets
  // req.isPublic; requireHumanIfPublic then challenges only anonymous demo
  // traffic. Reversing them would make an operator solve a puzzle to audit
  // their own file, and would challenge service tokens, which cannot render
  // a widget at all.
  app.post(
    "/api/audit",
    auditLimiter,
    requireScopeOrSession("audit:run"),
    requireHumanIfPublic("audit"),
    auditRoute,
  );
  app.post(
    "/api/url-scan",
    auditLimiter,
    requireScopeOrSession("scan:url"),
    requireHumanIfPublic("url-scan"),
    urlScanRoute,
  );

  // Batch: accepted and queued, never performed inline. See 7.10.
  app.post(
    "/api/audit/batch",
    auditLimiter,
    requireScopeOrSession("audit:run"),
    // A batch is many audits, so it is the most expensive thing an anonymous
    // visitor can ask for and the last one that should be unchallenged.
    requireHumanIfPublic("audit-batch"),
    batchRoute,
  );
  app.get(
    "/api/audit/batch/status",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    batchStatusRoute,
  );

  // Budget position. Read-only, and cheap, but it reports spend, so it is
  // scoped rather than public.
  app.get(
    "/api/budget",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    budgetRoute,
  );

  // Authentication. Login is rate limited hard: it is the one endpoint where
  // guessing is the attack, and every failure also earns a strike (3.1).
  //
  // Login is challenged for EVERYBODY, since there is no session yet to tell
  // an operator apart from a credential-stuffing list - which is precisely
  // the traffic this is here to price out.
  app.post(
    "/api/auth/login",
    rateLimit(execMax, execWindow),
    requireHuman("login"),
    loginRoute,
  );
  app.post("/api/auth/logout", logoutRoute);
  app.get("/api/auth/me", meRoute);

  // Log ingestion (7.12): the door a SIEM is built around. A service token
  // with events:ingest, or an operator - never anonymous, because a stranger
  // who can write events can bury a real incident under noise. The scope is
  // machine-appropriate (a log shipper is an agent by definition), unlike
  // execute and scan which are human-only.
  app.post(
    "/api/events",
    auditLimiter,
    requireScopeOrSession("events:ingest"),
    eventsIngestRoute,
  );

  // Detections (7.14): the alerts correlated from those events. A READ over the
  // same events, so a read scope suffices - unlike the write above. Summarises
  // who attacked whom, so it is operator/token, never anonymous.
  app.get(
    "/api/detections",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    detectionsRoute,
  );

  // History. Read-only and scoped: past findings are the product, not a demo.
  app.get(
    "/api/history",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    historyRoute,
  );
  app.get(
    "/api/weaknesses/search",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    searchRoute,
  );
  app.get(
    "/api/history/:ref",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    historyItemRoute,
  );

  // Privileged: runs programs on the host.
  //
  // rejectBearer comes FIRST and refuses any service token outright. No scope
  // permits command execution (5.3) and migration 140 will not store a token
  // claiming one - this is the third lock, at the door, because the cost of
  // the other two being wrong is remote code execution and the cost of this
  // line is nothing.
  //
  // requireOperator then demands a human session, in EVERY mode.
  app.post(
    "/api/execute",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    executeRoute,
  );

  // Privileged: sends packets to other machines.
  //
  // The same three locks as /api/execute, for the same reasons, and they are
  // repeated rather than shared because a helper that applied them would be
  // a helper somebody could forget to call. rejectBearer first: no MCP or CI
  // token may ever start a scan, whatever scopes it carries.
  app.post(
    "/api/scan",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    scanRoute,
  );

  // Privileged: reads this machine's own configuration and produces a map of
  // where it is weak. Sends no packets anywhere, but the report is sensitive,
  // so it takes the same three door-locks as /api/scan - rejectBearer first,
  // then a human operator - repeated rather than shared, per 7.9. The feature
  // switch and the fixed, input-free probe set are enforced inside 7.13.
  app.post(
    "/api/host/audit",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    hostAuditRoute,
  );

  // Machine-to-machine: authenticated by HMAC, so it needs the raw body.
  app.post(
    "/api/webhook",
    express.raw({ type: "application/json" }),
    rateLimit(hookMax, hookWindow),
    webhookRoute,
  );

  // Read-only. Both decide internally how much to reveal to whom.
  app.get("/api/runtime", runtimeRoute);
  app.get("/api/security/events", eventsRoute);

  // -------------------------------------------------------------------------
  // 8.1.4  The front end
  // -------------------------------------------------------------------------
  if (!IS_PRODUCTION) {
    // IMPORTED HERE, NOT AT THE TOP OF THE FILE.
    //
    // Vite is a devDependency. A production image installs with
    // `npm ci --omit=dev`, so the package is genuinely absent from the
    // deployed filesystem - and a static `import ... from "vite"` is resolved
    // when this MODULE loads, not when this BRANCH runs. The server would
    // fail to boot with ERR_MODULE_NOT_FOUND before a single line of
    // production code executed, and the message would name vite, which is the
    // one thing production is deliberately not using.
    //
    // A dynamic import inside the branch is only resolved if the branch is
    // taken. This is the same rule as 1.1: a module may READ configuration at
    // load time, but anything that ACTS on it belongs in a function.
    const { createServer: createViteServer } = await import("vite");

    // Vite in middleware mode gives hot reload without a second server.
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: [".up.railway.app"] },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath, { dotfiles: "deny" }));

    // AN UNKNOWN /api PATH IS A 404, NOT A WEB PAGE.
    //
    //   The single-page fallback below returns index.html for anything it
    //   does not recognise, which is correct for a browser and wrong for a
    //   program: a mistyped endpoint answered 200 with HTML, so a client
    //   parsing JSON failed on "<!doctype" and reported something that had
    //   nothing to do with the actual mistake.
    //
    //   This sits ABOVE the fallback so it wins, and it is reached only when
    //   no real route matched.
    app.use("/api", (req: Request, res: Response) =>
      res.status(404).json({
        error: `No such endpoint: ${req.method} /api${req.path}`,
      }),
    );

    // Single-page app: any unmatched path returns index.html so client-side
    // routing works on a hard refresh. The interface decides whether the path
    // is a real screen or a typo, because only it knows the route list (C1.2).
    app.get("*", (_req: Request, res: Response) =>
      res.sendFile(path.join(distPath, "index.html")),
    );
  }

  return app;
}

// ---------------------------------------------------------------------------
// 8.1.5  The honeypot trap
// ---------------------------------------------------------------------------
// Requesting one of these paths is not a mistake - see 3.8. Block first, then
// answer with something plausible so the scanner logs a "success" and moves
// on, rather than learning it has been detected.
function honeypotTrap(req: Request, res: Response, next: NextFunction) {
  if (!HONEYPOT_PATHS.has(req.path)) return next();

  const ip = getIP(req);
  const rid = getRid(req);
  blockIP(ip, `Honeypot: ${req.path}`, rid);
  siem("CRITICAL", "HONEYPOT_HIT", ip, rid, {
    path: req.path,
    method: req.method,
    ua: req.headers["user-agent"]?.slice(0, 120),
  });

  res.status(200).json({
    status: "ok",
    _token: crypto.randomBytes(32).toString("hex"),
    _note: "This endpoint is monitored.",
  });
}
