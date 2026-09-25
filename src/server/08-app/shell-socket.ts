
import type { Server } from "http";
import type { IncomingMessage } from "http";
import type { Duplex } from "stream";
import type { Request } from "express";
import { WebSocketServer, type WebSocket } from "ws";
import { OPERATOR_SHELL_ENABLED } from "../01-config/env.js";
import { resolveSession, sessionTokenFrom } from "../05-auth/session.js";
import { isOperatorEmail } from "../05-auth/access.js";
import { siem } from "../02-observability/siem.js";

const SHELL_PATH = "/api/shell";

const IDLE_TIMEOUT_MS = 30 * 60 * 1000;


interface Pty {
  write(data: string): void;
  resize(cols: number, rows: number): void;
  onData(cb: (data: string) => void): void;
  onExit(cb: (e: { exitCode: number }) => void): void;
  kill(): void;
}
interface PtyModule {
  spawn(
    file: string,
    args: string[],
    opts: { name: string; cols: number; rows: number; cwd: string; env: NodeJS.ProcessEnv },
  ): Pty;
}


async function operatorFromUpgrade(req: IncomingMessage): Promise<string | null> {
  try {
    const token = sessionTokenFrom(req as unknown as Request);
    if (!token) return null;
    const identity = await resolveSession(token);
    if (identity && isOperatorEmail(identity.email)) return identity.email;
    return null;
  } catch {
    return null;
  }
}


export function attachShellSocket(server: Server): void {
  if (!OPERATOR_SHELL_ENABLED) return;

  const wss = new WebSocketServer({ noServer: true });

  server.on("upgrade", (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    
    const url = req.url ?? "";
    if (!url.startsWith(SHELL_PATH)) return;

    void operatorFromUpgrade(req).then((email) => {
      if (!email) {
        
        socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
        socket.destroy();
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => openShell(ws, email));
    });
  });
}

async function openShell(ws: WebSocket, email: string): Promise<void> {
  let pty: PtyModule;
  try {
    
    pty = (await import("node-pty-prebuilt-multiarch")) as unknown as PtyModule;
  } catch {
    ws.send("\r\n\x1b[31mThe operator shell is enabled but node-pty is not installed on this host.\x1b[0m\r\n");
    ws.close();
    return;
  }

  const shell = process.env.SHELL || "/bin/bash";
  const term = pty.spawn(shell, [], {
    name: "xterm-256color",
    cols: 80,
    rows: 24,
    cwd: process.env.HOME || process.cwd(),
    env: process.env,
  });

  siem("HIGH", "OPERATOR_SHELL_OPENED", "local", "-", { user: email, shell });

  let idle = setTimeout(() => ws.close(), IDLE_TIMEOUT_MS);
  const touch = () => {
    clearTimeout(idle);
    idle = setTimeout(() => ws.close(), IDLE_TIMEOUT_MS);
  };

  
  term.onData((data) => {
    try {
      ws.send(data);
    } catch {
      
    }
  });
  term.onExit(() => ws.close());

  
  ws.on("message", (raw) => {
    touch();
    const text = raw.toString();
    if (text.startsWith("\x00")) {
      
      
      try {
        const msg = JSON.parse(text.slice(1)) as { resize?: [number, number] };
        if (msg.resize) term.resize(msg.resize[0], msg.resize[1]);
      } catch {
        
      }
      return;
    }
    term.write(text);
  });

  ws.on("close", () => {
    clearTimeout(idle);
    try {
      term.kill();
    } catch {
      
    }
    siem("INFO", "OPERATOR_SHELL_CLOSED", "local", "-", { user: email });
  });
}
