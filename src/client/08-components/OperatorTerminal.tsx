/**
 * ===========================================================================
 *  C8.13  OPERATOR TERMINAL - xterm.js over the shell WebSocket
 * ===========================================================================
 *
 *  WHAT IT IS
 *    A real terminal in the browser, wired to the PTY the server opens (8.5).
 *    Keystrokes go up the socket, output comes back, and a resize control keeps
 *    the remote tty the same size as the on-screen one - so vim, htop, tmux and
 *    ssh behave. It renders inside the shield overlay (C8.11) only when the
 *    server reports the shell is enabled AND the caller is an operator.
 *
 *  WHY THE SOCKET CARRIES NO TOKEN IN ITS URL
 *    The session is an HttpOnly cookie the browser attaches to the WebSocket
 *    upgrade on its own, and the server authenticates the upgrade from it (8.5).
 *    Putting a token in the URL would write it into logs and history; the cookie
 *    is the same path every other request already uses.
 *
 *  EDIT THIS FILE WHEN
 *    - the control-frame shape changes, or a second addon (links, search) is added.
 */
import { useEffect, useRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";

/** Build the ws:// or wss:// URL for the shell, same origin as the page. */
function shellUrl(): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/api/shell`;
}

export default function OperatorTerminal() {
  const hostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    // Palette tuned to the app: near-black ground, bone text, jaguar-gold cursor.
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: '"Geist Mono", ui-monospace, monospace',
      fontSize: 13,
      theme: {
        background: "#121316",
        foreground: "#ededee",
        cursor: "#e3a53d",
        selectionBackground: "#e3a53d55",
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host);
    fit.fit();

    const ws = new WebSocket(shellUrl());
    ws.binaryType = "arraybuffer";

    const sendResize = () => {
      if (ws.readyState !== WebSocket.OPEN) return;
      // A NUL-prefixed JSON control frame, so it never collides with keystrokes.
      ws.send("\x00" + JSON.stringify({ resize: [term.cols, term.rows] }));
    };

    ws.onopen = () => {
      term.writeln("\x1b[90mconnected to operator shell\x1b[0m");
      sendResize();
      term.focus();
    };
    ws.onmessage = (e) => {
      const data =
        typeof e.data === "string" ? e.data : new TextDecoder().decode(e.data as ArrayBuffer);
      term.write(data);
    };
    ws.onclose = () => term.writeln("\r\n\x1b[90m[session closed]\x1b[0m");
    ws.onerror = () => term.writeln("\r\n\x1b[31m[socket error]\x1b[0m");

    const onData = term.onData((d) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(d);
    });

    const onResize = () => {
      fit.fit();
      sendResize();
    };
    window.addEventListener("resize", onResize);

    return () => {
      window.removeEventListener("resize", onResize);
      onData.dispose();
      try {
        ws.close();
      } catch {
        /* already closing */
      }
      term.dispose();
    };
  }, []);

  return <div ref={hostRef} className="h-full w-full" />;
}
