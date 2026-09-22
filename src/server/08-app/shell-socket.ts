/**
 * ===========================================================================
 *  8.5  OPERATOR SHELL SOCKET - a real terminal, for a trusted host
 * ===========================================================================
 *
 *  WHAT THIS IS
 *    A WebSocket at /api/shell that gives an authenticated operator an
 *    interactive PTY on the machine running this server: xterm.js in the browser
 *    talks to a real shell here, so vim, htop, tmux, ssh, sudo prompts and
 *    arrow keys all work. It is the free-form counterpart to the allowlisted
 *    scanner runner (7.3) - and the whole reason it is a separate, off-by-default
 *    switch (OPERATOR_SHELL_ENABLED), not an extension of that allowlist.
 *
 *  WHY THIS IS SAFE ENOUGH TO EXIST, AND WHERE IT IS NOT
 *    The rule the project will not break is WHO, not WHAT: command execution is
 *    never available to an anonymous or public caller. This socket keeps that.
 *    Before a single byte reaches a shell it checks, in order:
 *      1. OPERATOR_SHELL_ENABLED   the feature switch, off by default.
 *      2. a valid session cookie   resolved the same way every route resolves it.
 *      3. isOperatorEmail          on the ALLOWED_OPERATORS list (5.2).
 *    What it does NOT do is constrain the command, on purpose. So it belongs on
 *    a host the operator owns and reaches privately (a tailnet), never on a
 *    public origin. That is a deployment decision, stated in .env.example.
 *
 *  WHY node-pty IS OPTIONAL AND LAZY
 *    A PTY is a native addon. The production image ships no compiler (see the
 *    Dockerfile), so node-pty-prebuilt-multiarch is an optionalDependency loaded
 *    only when a shell actually opens - the image builds and boots with the
 *    shell off even if no prebuild matched, and the operator's own host (with the
 *    prebuild, or a toolchain) gets a working terminal.
 *
 *  EDIT THIS FILE WHEN
 *    - the shell path, auth, or the PTY lifecycle changes.
 */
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
/** Kill an idle shell so a forgotten tab does not hold a login for ever. */
const IDLE_TIMEOUT_MS = 30 * 60 * 1000;

/**
 * Minimal typing for the slice of node-pty we use. The package is an optional
 * dependency loaded at runtime, so there is no import to take types from.
 */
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

/** Resolve the caller from the upgrade request's cookie; only headers are read. */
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

/**
 * Attach the shell WebSocket to the HTTP server. A no-op when the feature is
 * off, so an instance that never sets the flag pays nothing and exposes nothing.
 */
export function attachShellSocket(server: Server): void {
  if (!OPERATOR_SHELL_ENABLED) return;

  const wss = new WebSocketServer({ noServer: true });

  server.on("upgrade", (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    // Only our path; leave every other upgrade (e.g. Vite HMR in dev) alone.
    const url = req.url ?? "";
    if (!url.startsWith(SHELL_PATH)) return;

    void operatorFromUpgrade(req).then((email) => {
      if (!email) {
        // Fail closed: no operator, no socket. 401 then drop the connection.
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
    // Lazy, optional: absent on an image with no prebuild and no compiler.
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

  // PTY output -> browser.
  term.onData((data) => {
    try {
      ws.send(data);
    } catch {
      /* socket closing */
    }
  });
  term.onExit(() => ws.close());

  // Browser -> PTY. A message is either keystrokes or a JSON resize control.
  ws.on("message", (raw) => {
    touch();
    const text = raw.toString();
    if (text.startsWith("\x00")) {
      // Control frame: {"resize":[cols,rows]} prefixed with a NUL so it never
      // collides with real keystrokes the user types.
      try {
        const msg = JSON.parse(text.slice(1)) as { resize?: [number, number] };
        if (msg.resize) term.resize(msg.resize[0], msg.resize[1]);
      } catch {
        /* ignore a malformed control frame */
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
      /* already gone */
    }
    siem("INFO", "OPERATOR_SHELL_CLOSED", "local", "-", { user: email });
  });
}
