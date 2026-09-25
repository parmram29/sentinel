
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
