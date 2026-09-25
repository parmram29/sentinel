
import dgram from "dgram";
import net from "net";
import { envStr, envNum } from "../01-config/env.js";
import { hasDatabase } from "../02-data/pool.js";
import { siem } from "../02-observability/siem.js";
import { ingestEvents } from "./event.js";
import { lineToEvent } from "./parsers/index.js";

const ENABLED = process.env.SYSLOG_ENABLED === "true";
const BIND_HOST = envStr("SYSLOG_HOST", "0.0.0.0");



const UDP_PORT = envNum("SYSLOG_UDP_PORT", 5514);
const TCP_PORT = envNum("SYSLOG_TCP_PORT", 5514);


const FLUSH_AT = envNum("SYSLOG_FLUSH_AT", 500);

const FLUSH_MS = envNum("SYSLOG_FLUSH_MS", 1_000);

interface Pending {
  line: string;
  sourceName: string;
}

let udp: dgram.Socket | null = null;
let tcp: net.Server | null = null;
let timer: NodeJS.Timeout | null = null;
let buffer: Pending[] = [];
let flushing = false;


function accept(line: string, sourceName: string): void {
  if (!line.trim()) return;
  buffer.push({ line, sourceName });
  if (buffer.length >= FLUSH_AT) void flush();
}


async function flush(): Promise<void> {
  if (flushing || buffer.length === 0) return;
  flushing = true;
  const batch = buffer;
  buffer = [];
  try {
    const events = batch.map((p) => lineToEvent(p.line, p.sourceName));
    const result = await ingestEvents(events);
    
    
    if (result.accepted === 0 && result.rejected.length > 0)
      siem("WARN", "SYSLOG_BATCH_REJECTED", "syslog", "syslog", {
        count: batch.length,
        firstReason: result.rejected[0]?.reason,
      });
  } catch (err: any) {
    siem("HIGH", "SYSLOG_FLUSH_FAILED", "syslog", "syslog", {
      count: batch.length,
      error: err?.message ?? String(err),
    });
  } finally {
    flushing = false;
  }
}


export async function startSyslogServer(): Promise<boolean> {
  if (!ENABLED) return false;
  if (!hasDatabase()) {
    console.error(
      "[syslog] SYSLOG_ENABLED is set but there is no database. Events are " +
        "rows; set DATABASE_URL and run npm run migrate. Not binding.",
    );
    return false;
  }
  if (udp || tcp) return true; 

  timer = setInterval(() => void flush(), FLUSH_MS);
  timer.unref(); 

  
  udp = dgram.createSocket("udp4");
  udp.on("message", (msg, rinfo) => accept(msg.toString("utf8"), rinfo.address));
  udp.on("error", (err) =>
    siem("HIGH", "SYSLOG_UDP_ERROR", "syslog", "syslog", { error: err.message }),
  );

  
  tcp = net.createServer((socket) => {
    const peer = socket.remoteAddress ?? "unknown";
    let acc = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      acc += chunk;
      let nl: number;
      while ((nl = acc.indexOf("\n")) !== -1) {
        accept(acc.slice(0, nl).replace(/\r$/, ""), peer);
        acc = acc.slice(nl + 1);
      }
      
      if (acc.length > 64 * 1024) acc = "";
    });
    socket.on("end", () => {
      if (acc.trim()) accept(acc, peer); 
    });
    socket.on("error", () => void 0); 
  });
  tcp.on("error", (err) =>
    siem("HIGH", "SYSLOG_TCP_ERROR", "syslog", "syslog", { error: err.message }),
  );

  await new Promise<void>((resolve) =>
    udp!.bind(UDP_PORT, BIND_HOST, () => resolve()),
  );
  await new Promise<void>((resolve) =>
    tcp!.listen(TCP_PORT, BIND_HOST, () => resolve()),
  );

  siem("INFO", "SYSLOG_LISTENING", "syslog", "syslog", {
    host: BIND_HOST,
    udpPort: UDP_PORT,
    tcpPort: TCP_PORT,
  });
  console.error(
    `[syslog] listening udp/${UDP_PORT} tcp/${TCP_PORT} on ${BIND_HOST}`,
  );
  return true;
}


export async function stopSyslogServer(): Promise<void> {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  if (udp) {
    await new Promise<void>((resolve) => udp!.close(() => resolve()));
    udp = null;
  }
  if (tcp) {
    await new Promise<void>((resolve) => tcp!.close(() => resolve()));
    tcp = null;
  }
  await flush(); 
}
