/**
 * ===========================================================================
 *  2.2  THE CONNECTION POOL - the one way into PostgreSQL
 * ===========================================================================
 *
 *  WHERE THIS SITS IN THE LAYERING
 *    It is numbered 02, the same as observability, because it is a SIBLING of
 *    it rather than a layer above or below. The rule this codebase follows is
 *    that a module at layer N may import layers 1..N and never N+1. Two
 *    directories can share a number as long as neither imports the other.
 *
 *    So this file deliberately does NOT import siem (2.1). A pool's job is to
 *    hand out connections and report failures; deciding that a failure is a
 *    security event is somebody else's judgement, made one layer up. Keeping
 *    that decision out of here is what lets both live at layer 2 - and it
 *    also means the pool can be unit tested without a logger.
 *
 *  WHY A POOL AND NOT A CONNECTION
 *    Opening a PostgreSQL connection is expensive: a TCP handshake, then
 *    authentication, then the server forks a whole backend process for it.
 *    Doing that per request would add tens of milliseconds to every call and
 *    would let a burst of traffic exhaust the server's connection slots.
 *
 *    A pool opens a small number once and lends them out. A request borrows a
 *    connection, uses it, and returns it. Think of a library's reference
 *    section rather than buying a new copy of the book each time.
 *
 *  WHY max IS SMALL
 *    The instinct is to raise it under load. It is the wrong instinct.
 *    PostgreSQL runs a process per connection, so 500 connections means 500
 *    processes competing for the same CPUs and the same disk. Throughput goes
 *    DOWN. A pool a little larger than the core count, with requests queueing
 *    briefly for a connection, beats a huge pool thrashing the database.
 *
 *  EDIT THIS FILE WHEN
 *    - the pool size or timeouts need tuning
 *    - TLS settings change for a managed database
 */
import { Pool, type PoolClient, type QueryResultRow } from "pg";
import { envNum, envStr } from "../01-config/env.js";

let pool: Pool | null = null;

/**
 * The pool, built on first use.
 *
 * NOT built at import time, on purpose. That rule was learned the hard way:
 * the Supabase client used to be constructed when its module was imported,
 * which meant importing anything that transitively reached it threw
 * "supabaseUrl is required." before the startup check could print a message
 * explaining what was actually wrong. See src/server/__tests__/startup.test.ts.
 *
 * IMPORTING A MODULE MUST NOT DO ANYTHING.
 */
export function db(): Pool {
  if (pool) return pool;

  pool = new Pool({
    connectionString: envStr("DATABASE_URL", ""),

    // A little above the core count. See the note above on why bigger is
    // usually slower rather than faster.
    max: envNum("DB_POOL_MAX", 10),

    // Close a connection that has sat unused this long. Managed databases and
    // load balancers drop idle connections silently; letting the pool hold one
    // past that point means a request eventually borrows a dead socket.
    idleTimeoutMillis: envNum("DB_IDLE_TIMEOUT_MS", 30_000),

    // Fail fast when the database is unreachable. Without this the request
    // hangs until the client gives up, and the user sees nothing at all
    // rather than an error - which is strictly worse.
    connectionTimeoutMillis: envNum("DB_CONNECT_TIMEOUT_MS", 5_000),
  });

  // An idle connection can fail for reasons no query caused - the server
  // restarted, the network dropped it. Node's default for an unhandled 'error'
  // event on an EventEmitter is to CRASH THE PROCESS, so this handler is not
  // optional politeness. The pool discards the broken connection itself; this
  // exists so that discarding it does not take the server down.
  pool.on("error", (err) => {
    console.error("[db] idle client error:", err.message);
  });

  return pool;
}

/** True when a database is configured at all. */
export function hasDatabase(): boolean {
  return envStr("DATABASE_URL", "") !== "";
}

/** Run a query. Thin wrapper, kept so callers never touch the pool directly. */
export async function query<T extends QueryResultRow>(
  text: string,
  values: readonly unknown[] = [],
): Promise<T[]> {
  const result = await db().query<T>(text, values as unknown[]);
  return result.rows;
}

/**
 * Run several statements as ONE transaction.
 *
 * WHY THIS EXISTS AS A HELPER RATHER THAN AS A PATTERN TO REMEMBER
 *   A transaction that is opened and never closed holds its locks until the
 *   connection is returned or dies, and every other request wanting those
 *   rows waits behind it. The failure mode is the whole service appearing to
 *   hang, and the cause is one missing ROLLBACK in an error path.
 *
 *   Writing it once here means no caller can forget it. The finally block is
 *   what guarantees the connection is released even if COMMIT itself throws.
 *
 *   Nested calls are not supported and are not needed - PostgreSQL has
 *   savepoints for that, and nothing here wants them yet.
 */
export async function transaction<T>(
  work: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await db().connect();
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    // Rolling back can itself fail if the connection has already died. That
    // must not replace the ORIGINAL error, which is the one that explains
    // what actually went wrong.
    try {
      await client.query("ROLLBACK");
    } catch {
      /* the original error below is the one worth reporting */
    }
    throw err;
  } finally {
    client.release();
  }
}

/** Close the pool. For tests and for a clean shutdown. */
export async function closeDatabase(): Promise<void> {
  if (!pool) return;
  await pool.end();
  pool = null;
}
