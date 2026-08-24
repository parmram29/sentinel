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
 *      8  app             assembly, banner, listen
 *
 *  START HERE:  src/server/README.md  is the map - which file owns what, and
 *  which one to open for a given change.
 *
 *  Import order below is load-bearing: 01-config/env validates the environment
 *  at import time and exits if it is wrong, so it must be first.
 */
import "./src/server/01-config/env.js";
import { PORT } from "./src/server/01-config/env.js";
import { createApp } from "./src/server/08-app/create-app.js";
import { listen } from "./src/server/08-app/listen.js";

async function main() {
  const app = await createApp();
  listen(app, PORT);
}

main();
