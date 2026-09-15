/**
 * ===========================================================================
 *  8.4  SHUTDOWN - stopping without losing work or leaking money
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Catches SIGTERM and SIGINT, stops accepting new connections, lets
 *    in-flight work finish, closes the queue and the database, then exits.
 *
 *  WHY THIS FILE EXISTS AT ALL
 *    Until Phase 4 the server had no shutdown path, because nothing ever
 *    stopped it politely - a developer pressed Ctrl-C and Node died on the
 *    spot. Deployment changes that. `docker compose up -d` on a new image
 *    sends SIGTERM to the old container and waits ten seconds before SIGKILL,
 *    and that happens on EVERY deploy.
 *
 *    Node's default handler for SIGTERM is to exit immediately. So without
 *    this file, every deploy would kill requests mid-flight.
 *
 *  WHY THAT IS WORSE HERE THAN IN AN ORDINARY WEB APP
 *    Because of the ledger. An audit does this, in order:
 *
 *        1. hold    reserve the worst case in spend_window   (committed)
 *        2. call    the provider, which takes several seconds
 *        3. charge  settle what it actually cost, release the rest
 *
 *    Die during step 2 and step 1 has already committed. The hold is real
 *    money reserved against a cap, and the process that was going to release
 *    it no longer exists. Nothing is corrupted - the ledger is intact and the
 *    entries are honest - but the budget is now permanently smaller by the
 *    worst case of an audit that never happened. Do it once a deploy and the
 *    month's ceiling erodes with no bug anywhere to find.
 *
 *    Draining costs a few seconds and prevents that entirely.
 *
 *  WHY THERE IS A HARD DEADLINE
 *    Graceful cannot mean indefinite. Docker waits ten seconds, then sends
 *    SIGKILL, which is not catchable and gives none of the cleanup below a
 *    chance to run. A shutdown that has not finished by our own deadline is
 *    hung, and exiting on our own terms - after closing the queue and the
 *    pool - is strictly better than being killed with them open.
 *
 *  WHY THE SECOND SIGNAL EXITS IMMEDIATELY
 *    An operator pressing Ctrl-C twice is not asking again, they are saying
 *    the drain is not working. Honour it.
 *
 *  EDIT THIS FILE WHEN
 *    - a new long-lived resource is opened at boot (close it here, in reverse
 *      order of how it was opened)
 */
import type { Server } from "http";
import { stopQueue } from "../02-data/queue.js";
import { stopSyslogServer } from "../03-ingest/syslog-server.js";
import { closeDatabase } from "../02-data/pool.js";
import { envNum } from "../01-config/env.js";

/**
 * How long the whole drain may take.
 *
 * Docker's default grace period is 10s, so the default here is 8s: finish and
 * exit deliberately with two seconds to spare, rather than being SIGKILLed
 * halfway through closing the pool. compose sets stop_grace_period to match.
 */
const SHUTDOWN_DEADLINE_MS = envNum("SHUTDOWN_DEADLINE_MS", 8_000);

let shuttingDown = false;

/**
 * Register the signal handlers.
 *
 * Called from the entry point with the server returned by listen(), because
 * only the entry point knows about both.
 */
export function installShutdown(server: Server) {
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    process.on(signal, () => void shutdown(signal, server));
  }
}

async function shutdown(signal: string, server: Server) {
  if (shuttingDown) {
    // The operator asked twice. They mean it.
    console.error(`[Sentinel] ${signal} again - exiting now.`);
    process.exit(1);
  }
  shuttingDown = true;

  console.error(`[Sentinel] ${signal} received, draining.`);

  // A timer, not an await. If any step below wedges, this still fires and the
  // process still ends on our terms.
  //
  // unref() matters: a pending timer normally keeps Node alive, so without it
  // a clean fast shutdown would sit here waiting for a deadline it has already
  // beaten. It is only here to catch the slow case.
  const deadline = setTimeout(() => {
    console.error("[Sentinel] drain did not finish in time - exiting anyway.");
    process.exit(1);
  }, SHUTDOWN_DEADLINE_MS);
  deadline.unref();

  try {
    // 1. Stop accepting NEW connections. Existing ones keep running, which is
    //    the entire point - close() is not "cut everyone off", it is "serve
    //    who is already here and take nobody else".
    await new Promise<void>((resolve) => server.close(() => resolve()));

    // 1a. Stop the syslog listeners and flush the last accepted lines. Before
    //     the database, because the flush writes them; a no-op when the
    //     receiver was never enabled.
    await stopSyslogServer();

    // 2. Stop the queue. This lets pg-boss finish the job it is holding and
    //    put anything unstarted back, so another instance can pick it up.
    //    Before the database, because it needs the database to do it.
    await stopQueue();

    // 3. Close the pool last. Everything above may still need a connection.
    await closeDatabase();

    console.error("[Sentinel] drained cleanly.");
    process.exit(0);
  } catch (err) {
    // Report and still exit. A failure to close a pool that is about to be
    // discarded with the process is not worth staying alive over.
    console.error(
      "[Sentinel] error while draining:",
      err instanceof Error ? err.message : err,
    );
    process.exit(1);
  }
}
