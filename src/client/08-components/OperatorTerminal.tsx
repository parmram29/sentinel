
import { useEffect, useRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";


function shellUrl(): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/api/shell`;
}

export default function OperatorTerminal() {
  const hostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    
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
        
      }
      term.dispose();
    };
  }, []);

  return <div ref={hostRef} className="h-full w-full" />;
}
