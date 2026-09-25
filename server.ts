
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

  
  
  
  attachShellSocket(server);

  
  
  
  
  
  startSyslogServer().catch((err) =>
    console.error(
      "[syslog] receiver failed to start:",
      err instanceof Error ? err.message : err,
    ),
  );

  
  
  
  
  installShutdown(server);
}

main();
