
import type { Server } from "http";
import { stopQueue } from "../02-data/queue.js";
import { stopSyslogServer } from "../03-ingest/syslog-server.js";
import { closeDatabase } from "../02-data/pool.js";
import { envNum } from "../01-config/env.js";


const SHUTDOWN_DEADLINE_MS = envNum("SHUTDOWN_DEADLINE_MS", 8_000);

let shuttingDown = false;


export function installShutdown(server: Server) {
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.on(signal, () => void shutdown(signal, server));
  }
}

async function shutdown(signal: string, server: Server) {
  if (shuttingDown) {
    
    console.error(`[Sentinel] ${signal} again - exiting now.`);
    process.exit(1);
  }
  shuttingDown = true;

  console.error(`[Sentinel] ${signal} received, draining.`);

  
  
  
  
  
  
  const deadline = setTimeout(() => {
    console.error("[Sentinel] drain did not finish in time - exiting anyway.");
    process.exit(1);
  }, SHUTDOWN_DEADLINE_MS);
  deadline.unref();

  try {
    
    
    
    await new Promise<void>((resolve) => server.close(() => resolve()));

    
    
    
    await stopSyslogServer();

    
    
    
    await stopQueue();

    
    await closeDatabase();

    console.error("[Sentinel] drained cleanly.");
    process.exit(0);
  } catch (err) {
    
    
    console.error(
      "[Sentinel] error while draining:",
      err instanceof Error ? err.message : err,
    );
    process.exit(1);
  }
}
