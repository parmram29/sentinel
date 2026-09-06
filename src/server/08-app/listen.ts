/**
 * ===========================================================================
 *  8.3  LISTEN - start the server, and explain the one error everyone hits
 * ===========================================================================
 *
 *  THE EADDRINUSE MESSAGE IS THE POINT OF THIS FILE
 *    A Sentinel left running from an earlier session keeps the port AND keeps
 *    serving the code and the environment it read at ITS boot. Editing .env
 *    and restarting then changes nothing you can see: the new process dies on
 *    this error, the browser still talks to the old one, and every request
 *    fails for a reason that was fixed hours ago.
 *
 *    Node's default output for this is an unhandled 'error' event and a stack
 *    trace, which says none of that. This cost more debugging time than any
 *    other single problem in the project, so the fix is printed instead.
 */
import type { Express } from "express";
import { HOST } from "../01-config/env.js";
import { printBanner } from "./banner.js";

export function listen(app: Express, port: number) {
  const server = app.listen(port, HOST, () => printBanner(port));

  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code !== "EADDRINUSE") throw err;
    console.error(
      `\n[Sentinel] Port ${port} is already in use.\n\n` +
        `  Almost always this is an older Sentinel still running. It is serving\n` +
        `  the code and the .env it read when IT started, so nothing you have\n` +
        `  changed since is live - including anything this restart was meant to fix.\n\n` +
        `  Stop it, then start again:\n\n` +
        `    macOS / Linux:  lsof -ti tcp:${port} | xargs kill -9\n` +
        `    Windows:        netstat -ano | findstr :${port}   then  taskkill /PID <pid> /F\n\n` +
        `  Or run this one on another port:  PORT=3001 npm start\n`,
    );
    process.exit(1);
  });

  return server;
}
