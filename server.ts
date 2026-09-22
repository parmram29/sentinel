/**
 * ===========================================================================
 *  SENTINEL - server entry point
 * ===========================================================================
 *
 *  This file is deliberately tiny. It does two things: build the app, and
 *  listen. Everything else lives under src/server/, numbered so the directory
 *  listing is the table of contents.
 *
 *      1  config          settings, limits, model names and prices
 *      2  observability   the SIEM event log
 *      3  security        reputation, SSRF, allowlists, honeypots, breaker
 *      4  http            request identity, guards, rate limit, headers, CORS
 *      5  auth            who you are (Supabase) and what you may do
 *      6  ai              model ladder, budgets, error classification, audit
 *      7  routes          one file per endpoint
 *      8  app             assembly, banner, listen, shutdown
 *
 *  START HERE:  src/server/README.md  is the map - which file owns what, and
 *  which one to open for a given change.
 *
 *  Validation is called explicitly below rather than happening when a module
 *  is imported. Importing a file should not be able to kill the process - see
 *  the header of 01-config/env.ts for the bug that taught us that.
 */
import { PORT, validateEnvironment } from "./src/server/01-config/env.js";
import { createApp } from "./src/server/08-app/create-app.js";
import { listen } from "./src/server/08-app/listen.js";
import { installShutdown } from "./src/server/08-app/shutdown.js";
import { startSyslogServer } from "./src/server/03-ingest/syslog-server.js";
import { attachShellSocket } from "./src/server/08-app/shell-socket.js";

async function main() {
  validateEnvironment();
  const app = await createApp();
  const server = listen(app, PORT);

  // The interactive operator shell WebSocket (8.5). A no-op unless
  // OPERATOR_SHELL_ENABLED, and it authenticates every upgrade as an operator,
  // so an instance that never sets the flag exposes nothing.
  attachShellSocket(server);

  // Start the syslog receiver if it was deliberately enabled. Like the audit
  // worker, a failure here must not stop the web server: the HTTP ingest
  // endpoint and everything else keep working, and only network syslog is
  // affected. It is off unless SYSLOG_ENABLED=true, so this is usually a
  // no-op. See 3.25.
  startSyslogServer().catch((err) =>
    console.error(
      "[syslog] receiver failed to start:",
      err instanceof Error ? err.message : err,
    ),
  );

  // Registered here rather than inside listen(), because this is the only
  // place that owns the process. A library function that installs signal
  // handlers as a side effect is a library function that cannot be used
  // twice, and the test suite creates servers. See 8.4.
  installShutdown(server);
}

main();
