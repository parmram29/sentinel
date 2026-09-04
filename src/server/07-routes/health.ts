/**
 * ===========================================================================
 *  7.11  HEALTH - the one endpoint the infrastructure is allowed to ask
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Answers "is this process able to serve requests" in a few milliseconds,
 *    for Docker's HEALTHCHECK, for Caddy, and for anything watching the box.
 *
 *  WHY IT IS NOT /api/runtime
 *    /api/runtime describes the deployment: which model is configured, what
 *    the budget is, which features are on. That is useful to a person and
 *    interesting to an attacker, and it does real work to produce. A probe
 *    running every ten seconds should cost approximately nothing and reveal
 *    approximately nothing, which is a different endpoint.
 *
 *  WHY IT IS REGISTERED BEFORE THE IP GUARDS
 *    This is the important design decision in the file.
 *
 *    Every IP-based control in 03-security counts requests per address and
 *    blocks an address that crosses a threshold. A container healthcheck is,
 *    by definition, the most frequent and most repetitive caller the server
 *    will ever have. Put it behind those controls and the sequence is:
 *
 *        1. Docker polls /health every 10s from the gateway address
 *        2. the rate limiter counts it like any other caller
 *        3. the reputation system takes strikes and blocks the address
 *        4. /health starts returning a block response
 *        5. Docker declares the container unhealthy and RESTARTS it
 *        6. the restarted container is polled, and it happens again
 *
 *    A perfectly healthy server would restart-loop for ever, and every part
 *    of that loop is a control doing exactly what it was asked to do. This is
 *    not hypothetical - the same reputation system auto-blocked 127.0.0.1
 *    during development because a script polled the API too eagerly.
 *
 *    So the route is mounted above ipGuard, uaGuard, the JSON parser and the
 *    honeypot. That is safe precisely BECAUSE of what it does not do: no
 *    body, no parameters, no authentication, no user input reaches it, and
 *    the only work it performs is one trivial query with a timeout.
 *
 *  WHAT IT DELIBERATELY DOES NOT SAY
 *    No version, no hostname, no counts, no configuration, no error strings
 *    from the database. A failed dependency is reported as the word "down".
 *    An unauthenticated endpoint that reports a driver error is reporting the
 *    driver's version, the schema name, and often the username.
 *
 *  EDIT THIS FILE WHEN
 *    - a new dependency becomes REQUIRED to serve traffic (add a probe, and
 *      read the note on readiness below before you do)
 */
import type { Request, Response } from "express";
import { hasDatabase, query } from "../02-data/pool.js";

/** How long a dependency gets to answer before it is treated as down. */
const PROBE_TIMEOUT_MS = 2_000;

type Dependency = "up" | "down" | "not_configured";

/**
 * One cheap round trip to PostgreSQL, with a ceiling on how long it may take.
 *
 * The timeout is the whole point. A health probe that can hang inherits the
 * hang: the orchestrator's own timeout eventually fires, but by then the probe
 * has held a connection from a pool that the real traffic needs. Racing the
 * query against a timer means this function always returns quickly, and a
 * database that is merely slow is reported as down - which, for the purpose of
 * "can this instance serve requests", is the correct answer.
 */
async function probeDatabase(): Promise<Dependency> {
  if (!hasDatabase()) return "not_configured";

  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      query("SELECT 1"),
      new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error("timeout")), PROBE_TIMEOUT_MS);
      }),
    ]);
    return "up";
  } catch {
    // Swallowed on purpose. See "what it deliberately does not say" above.
    return "down";
  } finally {
    // Without this the timer keeps the event loop alive for two seconds after
    // a probe that already succeeded, on every single poll.
    if (timer) clearTimeout(timer);
  }
}

/**
 * GET /health
 *
 * 200 when this instance can serve requests, 503 when it cannot.
 *
 * ON LIVENESS VERSUS READINESS
 *   These are two different questions and conflating them is a common way to
 *   build a restart loop.
 *
 *     liveness   is the PROCESS wedged? If yes, restarting fixes it.
 *     readiness  should traffic be sent here? If no, wait - do not restart.
 *
 *   A database outage is a readiness problem, never a liveness one. Killing
 *   the application because PostgreSQL is down does not bring PostgreSQL back;
 *   it just removes the thing that would have recovered on its own the moment
 *   the database returned.
 *
 *   So there are two shapes of answer here, chosen by the caller:
 *
 *     GET /health              readiness - 503 if a dependency is down
 *     GET /health?probe=live   liveness  - 200 if the process is answering
 *
 *   docker-compose points its HEALTHCHECK at the liveness form for exactly
 *   that reason, and Caddy uses the readiness form to decide where to send
 *   traffic. Deploying with the wrong one of these is the bug this comment
 *   exists to prevent.
 */
export async function healthRoute(req: Request, res: Response) {
  // Answering this at all IS the liveness signal: the process is running, the
  // event loop is turning, and Express is routing. Nothing else needs asking,
  // and asking anything else would let an unrelated outage restart a healthy
  // process.
  if (req.query.probe === "live") {
    res.status(200).json({ status: "ok" });
    return;
  }

  const database = await probeDatabase();

  // "not_configured" is healthy. The server runs without a database - that is
  // the in-memory mode Phase 1 was careful to preserve - so treating an absent
  // DATABASE_URL as a failure would mark a deliberately configured deployment
  // permanently unready.
  const ready = database !== "down";

  res.status(ready ? 200 : 503).json({
    status: ready ? "ok" : "degraded",
    database,
  });
}
