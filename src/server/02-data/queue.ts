/**
 * ===========================================================================
 *  2.6  THE JOB QUEUE - audits that survive a restart
 * ===========================================================================
 *
 *  WHEN A QUEUE ACTUALLY EARNS ITS KEEP
 *    Not for one file. A single audit takes a few seconds, the caller is
 *    waiting for the answer, and holding the connection is the simplest thing
 *    that works. Putting that behind a queue would add polling, a status
 *    endpoint and a second failure mode to buy nothing.
 *
 *    It earns its keep for TWENTY files. A folder upload is minutes of work,
 *    and doing it in one request means:
 *      - the browser times out somewhere in the middle
 *      - a deploy or a crash loses everything already paid for
 *      - one provider hiccup on file 11 abandons files 12 to 20
 *      - nobody can see how far along it is
 *
 *    So /api/audit stays synchronous and a BATCH goes through here. That
 *    split is the design, not a compromise.
 *
 *  WHY pg-boss AND NOT REDIS
 *    pg-boss keeps its queues in the PostgreSQL this system already runs.
 *    Redis would be a second datastore to install, secure, back up, monitor
 *    and pay for - and it would introduce a state store that can disagree
 *    with the database about what happened.
 *
 *    Here a job and the inspection it produces commit to the SAME database,
 *    so "the job says done but no inspection exists" is not a state that can
 *    occur. That is worth more than the throughput Redis would add to a
 *    workload measured in tens of jobs an hour.
 *
 *  WHAT THE QUEUE GIVES THAT A LOOP DOES NOT
 *    - retries with exponential backoff, so a 503 waits rather than fails
 *    - durability: a job half-done at restart is picked up again
 *    - visibility: how many are queued, running, failed
 *    - one worker at a time, so twenty files cannot stampede the provider
 *
 *  EDIT THIS FILE WHEN
 *    - retry policy or concurrency changes
 *    - a second kind of job is added (a scanner run, in Phase 5)
 */
import { PgBoss } from "pg-boss";
import { envNum, envStr } from "../01-config/env.js";
import { hasDatabase, query } from "./pool.js";

export const AUDIT_QUEUE = "audit";

export interface AuditJob {
  batchId: string;
  engagementRef: string | null;
  sourceLabel: string | null;
  payload: string;
  analystId: number | null;
}

let boss: PgBoss | null = null;
let starting: Promise<PgBoss | null> | null = null;

/**
 * The queue, started on first use.
 *
 * Not at import time, for the same reason as everything else in this codebase:
 * importing a module must not open a connection, run migrations, or decide
 * anything. pg-boss creates its own schema on start(), which is emphatically
 * work.
 */
export async function queue(): Promise<PgBoss | null> {
  if (!hasDatabase()) return null;
  if (boss) return boss;

  // Concurrent callers must not each start their own instance - pg-boss would
  // then run several maintenance loops against the same tables.
  starting ??= (async () => {
    const instance = new PgBoss({
      connectionString: envStr("DATABASE_URL", ""),
      // pg-boss keeps its tables in their own schema so they cannot collide
      // with this project's, and `\dt` stays readable.
      schema: envStr("PGBOSS_SCHEMA", "boss"),
      // A small pool of its own. It polls, so it should not compete for the
      // application's connections.
      max: envNum("PGBOSS_POOL_MAX", 3),
    });

    // An error here would otherwise be an unhandled rejection, which in modern
    // Node ends the process - the whole server taken down by the job queue's
    // maintenance loop.
    instance.on("error", (err) => {
      console.error("[queue] pg-boss error:", err instanceof Error ? err.message : err);
    });

    await instance.start();
    await instance.createQueue(AUDIT_QUEUE);
    boss = instance;
    return instance;
  })();

  try {
    return await starting;
  } catch (err) {
    // Leave `starting` cleared so a later call can try again rather than
    // returning a rejected promise for the life of the process.
    starting = null;
    console.error(
      "[queue] could not start:",
      err instanceof Error ? err.message : err,
    );
    return null;
  }
}

/**
 * Retry policy.
 *
 * WHY EXPONENTIAL AND NOT A FIXED DELAY
 *   A fixed retry hammers a struggling provider at exactly the moment it is
 *   least able to cope, and turns one bad minute into a sustained load
 *   problem. Backing off gives it room to recover.
 *
 * WHY ONLY THREE ATTEMPTS
 *   Most audit failures are not transient - a bad key, a wrong model name, a
 *   payload the provider refuses. Retrying those is spending money to fail
 *   more slowly. Three covers a genuine blip; anything beyond it needs a
 *   person.
 */
const RETRY = {
  retryLimit: envNum("QUEUE_RETRY_LIMIT", 3),
  retryDelay: envNum("QUEUE_RETRY_DELAY_S", 20),
  retryBackoff: true,
  // A job that outlives this is stuck, not slow. Without it a crashed worker
  // leaves a job "active" for ever and nothing ever picks it up again.
  expireInSeconds: envNum("QUEUE_EXPIRE_S", 600),
} as const;

/** Enqueue one audit. Returns the job id, or null when there is no queue. */
export async function enqueueAudit(job: AuditJob): Promise<string | null> {
  const b = await queue();
  if (!b) return null;
  return b.send(AUDIT_QUEUE, job, RETRY);
}

/**
 * Start consuming audit jobs.
 *
 * WHY localConcurrency IS ONE BY DEFAULT
 *   Twenty files arriving at once must not become twenty simultaneous calls
 *   to a provider that rate limits, nor twenty simultaneous claims on a
 *   budget. One at a time is slower and is the correct default; raise it only
 *   after measuring, and only if the provider tolerates it.
 */
export async function workAudits(
  handler: (job: AuditJob) => Promise<void>,
): Promise<boolean> {
  const b = await queue();
  if (!b) return false;

  await b.work<AuditJob>(
    AUDIT_QUEUE,
    { localConcurrency: envNum("QUEUE_CONCURRENCY", 1) },
    async (jobs) => {
      for (const job of jobs) {
        // Throwing is how a job is FAILED, which is what triggers the retry.
        // Swallowing errors here would mark it complete and the work would be
        // silently lost.
        await handler(job.data);
      }
    },
  );
  return true;
}

/**
 * Live counts by state.
 *
 * WHY THIS QUERIES THE JOB TABLE INSTEAD OF CALLING getQueue()
 *   pg-boss's getQueue() returns counts maintained by its periodic
 *   monitoring pass, not a live read. That is fine for a metrics graph and
 *   wrong for a status endpoint: a caller polling "is my batch done" would
 *   see queued: 0 while six jobs sat waiting, and reasonably conclude the
 *   work had vanished.
 *
 *   So this reads the state directly. It couples to pg-boss's table layout,
 *   which is a real cost and the reason the call is wrapped: if a future
 *   version moves the table, this falls back to the snapshot counts rather
 *   than failing the endpoint.
 */
export interface QueueDepth {
  queued: number;
  active: number;
  retrying: number;
  failed: number;
  completed: number;
  live: boolean;
}

export async function queueDepth(): Promise<QueueDepth | null> {
  const b = await queue();
  if (!b) return null;

  const schema = envStr("PGBOSS_SCHEMA", "boss");
  try {
    const rows = await query<{ state: string; n: string }>(
      `SELECT state, count(*)::text AS n
         FROM ${schema}.job
        WHERE name = $1
        GROUP BY state`,
      [AUDIT_QUEUE],
    );
    const by = new Map(rows.map((r) => [r.state, Number(r.n)]));
    return {
      // created + retry are both "waiting"; retry is waiting out a BACKOFF,
      // which is the system working as designed rather than a problem, so it
      // is reported separately.
      queued: by.get("created") ?? 0,
      active: by.get("active") ?? 0,
      retrying: by.get("retry") ?? 0,
      failed: by.get("failed") ?? 0,
      completed: by.get("completed") ?? 0,
      live: true,
    };
  } catch {
    const size = await b.getQueue(AUDIT_QUEUE).catch(() => null);
    return {
      queued: size?.readyCount ?? 0,
      active: size?.activeCount ?? 0,
      retrying: size?.deferredCount ?? 0,
      failed: size?.failedCount ?? 0,
      completed: size?.totalCount ?? 0,
      // Named so a caller can tell a stale snapshot from a live read rather
      // than having to guess why the numbers look wrong.
      live: false,
    };
  }
}

/** Shut down cleanly. For tests and for a graceful stop. */
export async function stopQueue(): Promise<void> {
  if (!boss) return;
  // graceful: let a job that is mid-flight finish rather than killing it
  // partway and relying on the retry to clean up.
  await boss.stop({ graceful: true }).catch(() => {});
  boss = null;
  starting = null;
}
