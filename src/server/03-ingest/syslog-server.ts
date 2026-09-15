/**
 * ===========================================================================
 *  3.25  SYSLOG RECEIVER - the listener a device ships to with no agent
 * ===========================================================================
 *
 *  WHAT IT IS
 *    A UDP and TCP listener that speaks syslog, so a router, firewall, or any
 *    Unix box can point its logs here with one line of its own config and no
 *    software installed on it. Each line is parsed (3.24), normalised, and
 *    stored through the same ingestEvents path the HTTP endpoint uses (3.20) -
 *    one gate, whether an event arrived over a socket or an API call.
 *
 *  OFF BY DEFAULT, AND WHY THAT IS NOT TIMIDITY
 *    Syslog the protocol has no authentication: anything that can reach the
 *    port can write events, and a flood of forged events is a denial-of-truth
 *    attack that buries a real incident. So the receiver only binds when
 *    SYSLOG_ENABLED=true is set deliberately, and the operator is expected to
 *    put it on a trusted network segment or behind a firewall - the same
 *    posture every real syslog collector takes. It also needs a database,
 *    because an event is a row; with none, it declines to bind rather than
 *    accept traffic it cannot keep.
 *
 *  WHY IT BATCHES INSTEAD OF STORING EACH LINE
 *    A busy host emits thousands of lines a second. One INSERT transaction per
 *    datagram would spend the database on overhead. Lines are buffered and
 *    flushed on a short timer, or immediately when the buffer is full, so a
 *    burst becomes a few transactions instead of thousands. The cost is up to
 *    one flush interval of delay before an event is queryable, which for a log
 *    pipeline is the right trade.
 *
 *  TCP FRAMING
 *    This reads newline-delimited lines, which is what the common senders
 *    (rsyslog's plain TCP, logger, netcat) write. RFC 6587 octet-counting is
 *    not handled; a sender that uses it should use UDP or the HTTP endpoint.
 *
 *  WHY THE MODULE HOLDS THE SOCKETS
 *    Like the queue (2.x), the sockets live in module state with start/stop
 *    functions, so shutdown.ts can close them in its drain the same way it
 *    stops the queue - without the entry point threading a handle through.
 *
 *  EDIT THIS FILE WHEN
 *    - the framing, batching, or bind configuration changes
 */
import dgram from "dgram";
import net from "net";
import { envStr, envNum } from "../01-config/env.js";
import { hasDatabase } from "../02-data/pool.js";
import { siem } from "../02-observability/siem.js";
import { ingestEvents } from "./event.js";
import { lineToEvent } from "./parsers/index.js";

const ENABLED = process.env.SYSLOG_ENABLED === "true";
const BIND_HOST = envStr("SYSLOG_HOST", "0.0.0.0");
// 514 is the well-known port but needs root to bind. Default to an
// unprivileged port; an operator who wants 514 sets it and runs with the
// capability to bind it.
const UDP_PORT = envNum("SYSLOG_UDP_PORT", 5514);
const TCP_PORT = envNum("SYSLOG_TCP_PORT", 5514);

/** Flush when the buffer reaches this many lines, whatever the timer says. */
const FLUSH_AT = envNum("SYSLOG_FLUSH_AT", 500);
/** Flush at least this often, so a quiet source is not held indefinitely. */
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

/** Add one line to the buffer, flushing early if it is now full. */
function accept(line: string, sourceName: string): void {
  if (!line.trim()) return;
  buffer.push({ line, sourceName });
  if (buffer.length >= FLUSH_AT) void flush();
}

/** Turn the buffered lines into events and store them in one batch. */
async function flush(): Promise<void> {
  if (flushing || buffer.length === 0) return;
  flushing = true;
  const batch = buffer;
  buffer = [];
  try {
    const events = batch.map((p) => lineToEvent(p.line, p.sourceName));
    const result = await ingestEvents(events);
    // A whole batch rejected from the socket means malformed traffic or a
    // sender pointed at the wrong port. Worth a note; not worth stopping for.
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

/**
 * Bind the UDP and TCP listeners, if enabled and a database is present.
 * Returns true when it bound, false when it deliberately did not, so the
 * caller can log the reason without treating "off" as an error.
 */
export async function startSyslogServer(): Promise<boolean> {
  if (!ENABLED) return false;
  if (!hasDatabase()) {
    console.error(
      "[syslog] SYSLOG_ENABLED is set but there is no database. Events are " +
        "rows; set DATABASE_URL and run npm run migrate. Not binding.",
    );
    return false;
  }
  if (udp || tcp) return true; // already running

  timer = setInterval(() => void flush(), FLUSH_MS);
  timer.unref(); // the flush timer must not keep the process alive on its own

  // ---- UDP: one datagram is (usually) one message ----
  udp = dgram.createSocket("udp4");
  udp.on("message", (msg, rinfo) => accept(msg.toString("utf8"), rinfo.address));
  udp.on("error", (err) =>
    siem("HIGH", "SYSLOG_UDP_ERROR", "syslog", "syslog", { error: err.message }),
  );

  // ---- TCP: a newline-delimited stream, buffered per connection ----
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
      // A single overlong line with no newline is a runaway sender, not a log.
      if (acc.length > 64 * 1024) acc = "";
    });
    socket.on("end", () => {
      if (acc.trim()) accept(acc, peer); // a last line with no trailing newline
    });
    socket.on("error", () => void 0); // a peer resetting is not our problem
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

/**
 * Stop the listeners and flush what is buffered, so a shutdown does not drop
 * the lines already accepted. Called from shutdown.ts in the drain, before the
 * database closes - it needs the pool to write the last batch.
 */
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
  await flush(); // the last accepted lines, before the pool goes away
}
