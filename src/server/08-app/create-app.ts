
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
import { allowAnalysis, requireOperator, requireTenant } from "../05-auth/access.js";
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
import { adminOverviewRoute } from "../07-routes/admin.js";
import {
  githubReposRoute,
  dependencyScanRoute,
  remediateRoute,
} from "../07-routes/github-remediate.js";
import {
  repoScanPreviewRoute,
  repoScanRunRoute,
} from "../07-routes/github-repo-scan.js";
import { eventLogRoute, eventLogItemRoute } from "../07-routes/event-log.js";
import { webhookRoute } from "../07-routes/webhook.js";
import { runtimeRoute } from "../07-routes/runtime.js";
import { budgetRoute } from "../07-routes/budget.js";
import {
  historyItemRoute,
  historyRoute,
  searchRoute,
  tenantHistoryRoute,
  tenantHistoryItemRoute,
} from "../07-routes/history.js";
import { loginRoute, logoutRoute, meRoute, signupRoute } from "../07-routes/auth.js";
import { batchRoute, batchStatusRoute } from "../07-routes/batch.js";
import { startAuditWorker } from "../06-ai/worker.js";
import { eventsRoute } from "../07-routes/events.js";
import { eventsIngestRoute } from "../07-routes/events.ingest.js";
import { detectionsRoute } from "../07-routes/detections.js";
import { healthRoute } from "../07-routes/health.js";
import { githubSetupRoute, githubInstallationsRoute } from "../07-routes/github-setup.js";
import {
  tenantGithubLoginRoute,
  tenantGithubCallbackRoute,
  tenantMeRoute,
  tenantLogoutRoute,
} from "../07-routes/tenant-auth.js";
import {
  tenantKeyStatusRoute,
  setTenantKeyRoute,
  clearTenantKeyRoute,
  deleteTenantAccountRoute,
} from "../07-routes/tenant-settings.js";
import { tenantTriageRoute } from "../07-routes/tenant-triage.js";

export async function createApp() {
  const app = express();

  
  
  
  
  
  
  
  
  app.set("trust proxy", TRUST_PROXY_HOPS);

  
  
  
  
  
  
  if (hasDatabase()) registerSink(guardEventSink);

  
  
  
  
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

  
  
  
  
  
  
  
  
  
  app.get("/health", healthRoute);

  app.use(corsMiddleware);
  app.use(ipGuard);
  app.use(uaGuard);

  
  
  
  
  const jsonParser = express.json({ limit: JSON_BODY_LIMIT_BYTES });
  app.use((req: Request, res: Response, next: NextFunction) =>
    req.path === "/api/webhook" ? next() : jsonParser(req, res, next),
  );

  app.use(honeypotTrap);

  
  
  
  const [auditMax, auditWindow] = RATE_LIMITS.audit;
  const [execMax, execWindow] = RATE_LIMITS.execute;
  const [hookMax, hookWindow] = RATE_LIMITS.webhook;

  
  
  
  const auditLimiter = rateLimit(auditMax, auditWindow, { skipOperators: true });

  
  
  
  
  
  app.use("/api", bearerAuth);

  
  
  
  
  
  
  
  
  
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

  
  app.post(
    "/api/audit/batch",
    auditLimiter,
    requireScopeOrSession("audit:run"),
    
    
    requireHumanIfPublic("audit-batch"),
    batchRoute,
  );
  app.get(
    "/api/audit/batch/status",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    batchStatusRoute,
  );

  
  
  app.get(
    "/api/budget",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    budgetRoute,
  );

  
  
  
  
  
  
  app.post(
    "/api/auth/login",
    rateLimit(execMax, execWindow),
    requireHuman("login"),
    loginRoute,
  );
  app.post(
    "/api/auth/signup",
    rateLimit(execMax, execWindow),
    requireHuman("signup"),
    signupRoute,
  );
  app.post("/api/auth/logout", logoutRoute);
  app.get("/api/auth/me", meRoute);

  
  
  
  
  
  app.post(
    "/api/events",
    auditLimiter,
    requireScopeOrSession("events:ingest"),
    eventsIngestRoute,
  );

  
  
  
  app.get(
    "/api/detections",
    auditLimiter,
    requireScopeOrSession("audit:read"),
    detectionsRoute,
  );

  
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



  app.get(
    "/api/admin/overview",
    auditLimiter,
    rejectBearer,
    requireOperator,
    adminOverviewRoute,
  );

  
  
  
  
  
  
  
  
  
  app.post(
    "/api/execute",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    executeRoute,
  );

  
  
  
  
  
  
  app.post(
    "/api/scan",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    scanRoute,
  );

  
  
  
  
  
  app.post(
    "/api/host/audit",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    hostAuditRoute,
  );



  app.get(
    "/api/github/repos",
    auditLimiter,
    rejectBearer,
    requireOperator,
    githubReposRoute,
  );
  app.post(
    "/api/github/dependency-scan",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    dependencyScanRoute,
  );
  app.post(
    "/api/github/remediate",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    remediateRoute,
  );
  app.post(
    "/api/github/repo-scan/preview",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    repoScanPreviewRoute,
  );
  app.post(
    "/api/github/repo-scan",
    rateLimit(execMax, execWindow),
    rejectBearer,
    requireOperator,
    repoScanRunRoute,
  );



  app.get(
    "/api/events/log",
    auditLimiter,
    rejectBearer,
    requireOperator,
    eventLogRoute,
  );
  app.get(
    "/api/events/log/:ref",
    auditLimiter,
    rejectBearer,
    requireOperator,
    eventLogItemRoute,
  );

  
  app.post(
    "/api/webhook",
    express.raw({ type: "application/json" }),
    rateLimit(hookMax, hookWindow),
    webhookRoute,
  );


  app.get("/api/runtime", runtimeRoute);
  app.get("/api/security/events", eventsRoute);


  app.get("/api/github/setup", githubSetupRoute);
  app.get("/api/github/installations", githubInstallationsRoute);

  app.get("/api/tenant/github/login", tenantGithubLoginRoute);
  app.get("/api/tenant/github/callback", tenantGithubCallbackRoute);
  app.get("/api/tenant/me", tenantMeRoute);
  app.post("/api/tenant/logout", tenantLogoutRoute);

  app.get("/api/tenant/key", requireTenant, tenantKeyStatusRoute);
  app.post("/api/tenant/key", requireTenant, setTenantKeyRoute);
  app.delete("/api/tenant/key", requireTenant, clearTenantKeyRoute);

  app.get("/api/tenant/history", auditLimiter, requireTenant, tenantHistoryRoute);
  app.get("/api/tenant/history/:ref", auditLimiter, requireTenant, tenantHistoryItemRoute);
  app.patch("/api/tenant/weakness/:id/triage", requireTenant, tenantTriageRoute);
  app.delete("/api/tenant/account", requireTenant, deleteTenantAccountRoute);

  
  
  
  if (!IS_PRODUCTION) {
    
    
    
    
    
    
    
    
    
    
    
    
    
    const { createServer: createViteServer } = await import("vite");

    
    const vite = await createViteServer({
      server: { middlewareMode: true, allowedHosts: [".up.railway.app"] },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath, { dotfiles: "deny" }));

    
    
    
    
    
    
    
    
    
    
    app.use("/api", (req: Request, res: Response) =>
      res.status(404).json({
        error: `No such endpoint: ${req.method} /api${req.path}`,
      }),
    );

    
    
    
    app.get("*", (_req: Request, res: Response) =>
      res.sendFile(path.join(distPath, "index.html")),
    );
  }

  return app;
}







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
